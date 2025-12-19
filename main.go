package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	gssh "github.com/gliderlabs/ssh"
)

// -----------------------------
// Telnet protocol (minimal but real negotiation)
// -----------------------------

const (
	IAC  = 255
	DONT = 254
	DO   = 253
	WONT = 252
	WILL = 251
	SB   = 250
	SE   = 240

	// Common options
	OPT_BINARY   = 0
	OPT_ECHO     = 1
	OPT_SGA      = 3
	OPT_TTYPE    = 24
	OPT_NAWS     = 31
	OPT_LINEMODE = 34

	// TTYPE subnegotiation values
	TTYPE_IS   = 0
	TTYPE_SEND = 1
)

type TelnetPolicy struct {
	TerminalType string
	EnableEcho   bool // If true, we will accept/allow remote ECHO; usually fine for serial concentrators.
}

type TelnetConn struct {
	c      net.Conn
	policy TelnetPolicy

	mu sync.Mutex // protect writes

	// Track negotiated state
	localEnabled  map[byte]bool // options we (client) have enabled (WILL)
	remoteEnabled map[byte]bool // options remote (server) has enabled (WILL)

	// Whether remote has asked us to DO NAWS (so we should send SB NAWS)
	remoteWantsNAWS bool
}

func NewTelnetConn(c net.Conn, policy TelnetPolicy) *TelnetConn {
	return &TelnetConn{
		c:             c,
		policy:        policy,
		localEnabled:  make(map[byte]bool),
		remoteEnabled: make(map[byte]bool),
	}
}

func (t *TelnetConn) Close() error { return t.c.Close() }

func (t *TelnetConn) sendCommand(cmd byte, opt byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := t.c.Write([]byte{IAC, cmd, opt})
	return err
}

func (t *TelnetConn) sendSubneg(opt byte, payload []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	// IAC SB <opt> <payload> IAC SE
	buf := make([]byte, 0, 3+len(payload)+2)
	buf = append(buf, IAC, SB, opt)
	buf = append(buf, payload...)
	buf = append(buf, IAC, SE)

	_, err := t.c.Write(buf)
	return err
}

// WriteData writes "user data" to the telnet connection, escaping IAC bytes.
func (t *TelnetConn) WriteData(p []byte) (int, error) {
	// Per Telnet, literal 255 must be doubled.
	escaped := make([]byte, 0, len(p))
	for _, b := range p {
		escaped = append(escaped, b)
		if b == IAC {
			escaped = append(escaped, IAC)
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	return t.c.Write(escaped)
}

// Proactive negotiation: request a common, console-friendly mode.
func (t *TelnetConn) NegotiateCommon(initialWidth, initialHeight int) error {
	// Ask for binary both directions
	_ = t.sendCommand(DO, OPT_BINARY)
	_ = t.sendCommand(WILL, OPT_BINARY)
	// Suppress go-ahead both directions
	_ = t.sendCommand(DO, OPT_SGA)
	_ = t.sendCommand(WILL, OPT_SGA)

	// Refuse linemode (common for terminal-style telnet servers, but often undesirable for serial)
	_ = t.sendCommand(DONT, OPT_LINEMODE)
	_ = t.sendCommand(WONT, OPT_LINEMODE)

	// Offer terminal type and window size (server may DO them)
	_ = t.sendCommand(WILL, OPT_TTYPE)
	_ = t.sendCommand(WILL, OPT_NAWS)

	// If server later DO NAWS, we will SB NAWS. We can also send once immediately
	// only if already negotiated; otherwise we wait until server requests it.
	if initialWidth > 0 && initialHeight > 0 && t.remoteWantsNAWS {
		_ = t.SendNAWS(initialWidth, initialHeight)
	}

	return nil
}

func (t *TelnetConn) SendNAWS(width, height int) error {
	// NAWS is 16-bit unsigned big-endian: width, height
	if width < 0 {
		width = 0
	}
	if height < 0 {
		height = 0
	}
	if width > 65535 {
		width = 65535
	}
	if height > 65535 {
		height = 65535
	}
	payload := []byte{
		byte((width >> 8) & 0xFF), byte(width & 0xFF),
		byte((height >> 8) & 0xFF), byte(height & 0xFF),
	}
	return t.sendSubneg(OPT_NAWS, payload)
}

// Decide whether we support enabling an option locally (answering DO with WILL/WONT).
func (t *TelnetConn) supportsLocal(opt byte) bool {
	switch opt {
	case OPT_BINARY, OPT_SGA, OPT_NAWS, OPT_TTYPE:
		return true
	default:
		return false
	}
}

// Decide whether we support remote enabling an option (answering WILL with DO/DONT).
func (t *TelnetConn) supportsRemote(opt byte) bool {
	switch opt {
	case OPT_BINARY, OPT_SGA:
		return true
	case OPT_ECHO:
		return t.policy.EnableEcho
	default:
		return false
	}
}

// handleNegotiation handles DO/DONT/WILL/WONT for a single option.
func (t *TelnetConn) handleNegotiation(cmd, opt byte) {
	switch cmd {
	case DO:
		// Remote asks us to enable opt (we should reply WILL/WONT).
		if t.supportsLocal(opt) {
			if !t.localEnabled[opt] {
				t.localEnabled[opt] = true
				_ = t.sendCommand(WILL, opt)
			}
			if opt == OPT_NAWS {
				t.remoteWantsNAWS = true
			}
		} else {
			if t.localEnabled[opt] {
				t.localEnabled[opt] = false
			}
			_ = t.sendCommand(WONT, opt)
		}
	case DONT:
		// Remote asks us to disable opt
		if t.localEnabled[opt] {
			t.localEnabled[opt] = false
		}
		_ = t.sendCommand(WONT, opt)
	case WILL:
		// Remote will enable opt (we should reply DO/DONT).
		if t.supportsRemote(opt) {
			if !t.remoteEnabled[opt] {
				t.remoteEnabled[opt] = true
				_ = t.sendCommand(DO, opt)
			}
		} else {
			if t.remoteEnabled[opt] {
				t.remoteEnabled[opt] = false
			}
			_ = t.sendCommand(DONT, opt)
		}
	case WONT:
		// Remote will disable opt
		if t.remoteEnabled[opt] {
			t.remoteEnabled[opt] = false
		}
		_ = t.sendCommand(DONT, opt)
	}
}

// handleSubneg handles SB ... SE for options we care about (TTYPE/NAWS mostly).
func (t *TelnetConn) handleSubneg(opt byte, payload []byte) {
	switch opt {
	case OPT_TTYPE:
		// Payload: <TTYPE_SEND> or <TTYPE_IS> ... (we care about SEND)
		if len(payload) >= 1 && payload[0] == TTYPE_SEND {
			term := t.policy.TerminalType
			if term == "" {
				term = "xterm-256color"
			}
			// Respond: IAC SB TTYPE IS <term> IAC SE
			resp := append([]byte{TTYPE_IS}, []byte(term)...)
			_ = t.sendSubneg(OPT_TTYPE, resp)
		}
	default:
		// Ignore unknown subnegotiations safely.
	}
}

// ReadData reads from telnet connection, strips telnet commands, and returns only user data bytes.
func (t *TelnetConn) ReadData(buf []byte) (int, error) {
	// We'll read raw bytes from the socket into a temp buffer, then parse them,
	// writing data bytes into buf until it's full or the read ends.
	raw := make([]byte, 4096)
	nRaw, err := t.c.Read(raw)
	if nRaw == 0 && err != nil {
		return 0, err
	}
	raw = raw[:nRaw]

	outN := 0

	// Telnet parser state
	const (
		stData = iota
		stIAC
		stNegotiateCmd
		stNegotiateOpt
		stSB
		stSBOpt
		stSBData
		stSBIAC
	)

	state := stData
	var negCmd byte
	var sbOpt byte
	sbPayload := make([]byte, 0, 256)

	for i := 0; i < len(raw); i++ {
		b := raw[i]

		switch state {
		case stData:
			if b == IAC {
				state = stIAC
				continue
			}
			if outN < len(buf) {
				buf[outN] = b
				outN++
			}
		case stIAC:
			switch b {
			case IAC:
				// Escaped 255 -> literal 255 data byte
				if outN < len(buf) {
					buf[outN] = IAC
					outN++
				}
				state = stData
			case DO, DONT, WILL, WONT:
				negCmd = b
				state = stNegotiateOpt
			case SB:
				state = stSBOpt
				sbPayload = sbPayload[:0]
			case SE:
				// Unexpected; ignore
				state = stData
			default:
				// Other IAC commands (NOP, GA, etc.) ignored
				state = stData
			}
		case stNegotiateOpt:
			// b is option code
			t.handleNegotiation(negCmd, b)
			state = stData
		case stSBOpt:
			sbOpt = b
			state = stSBData
		case stSBData:
			if b == IAC {
				state = stSBIAC
			} else {
				sbPayload = append(sbPayload, b)
			}
		case stSBIAC:
			if b == SE {
				// End of subnegotiation
				t.handleSubneg(sbOpt, sbPayload)
				state = stData
			} else if b == IAC {
				// Escaped IAC inside SB payload
				sbPayload = append(sbPayload, IAC)
				state = stSBData
			} else {
				// Some other command; treat as data continuation
				state = stSBData
			}
		default:
			state = stData
		}
	}

	if outN == 0 && err != nil {
		// If we parsed no data but underlying read ended with error, return error.
		return 0, err
	}
	return outN, nil
}

// -----------------------------
// Selector → port mapping
// -----------------------------

type Mapping struct {
	// Selector string -> port number
	Ports map[string]int `json:"ports"`
}

func loadMapping(path string) (*Mapping, error) {
	if path == "" {
		return &Mapping{Ports: map[string]int{}}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Mapping
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.Ports == nil {
		m.Ports = map[string]int{}
	}
	return &m, nil
}

func selectorToPort(selector string, basePort int, m *Mapping) (int, error) {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return 0, errors.New("empty selector (SSH username)")
	}

	// First try explicit map
	if m != nil {
		if p, ok := m.Ports[selector]; ok {
			return p, nil
		}
	}

	// Numeric selector: "1" -> basePort, "2" -> basePort+1
	if n, err := strconv.Atoi(selector); err == nil && n > 0 {
		return basePort + (n - 1), nil
	}

	return 0, fmt.Errorf("unknown selector %q (not numeric and not in mapping)", selector)
}

// -----------------------------
// SSH server handler
// -----------------------------

func handleSession(vspcHost string, basePort int, mapping *Mapping, telnetTerm string, telnetEcho bool) func(gssh.Session) {
	return func(s gssh.Session) {
		selector := s.User() // comes from ssh -l <selector> host  or  <selector>@host

		port, err := selectorToPort(selector, basePort, mapping)
		if err != nil {
			_, _ = io.WriteString(s, err.Error()+"\n")
			return
		}

		addr := net.JoinHostPort(vspcHost, strconv.Itoa(port))
		d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		conn, err := d.Dial("tcp", addr)
		if err != nil {
			_, _ = io.WriteString(s, fmt.Sprintf("failed to connect to VSPC at %s: %v\n", addr, err))
			return
		}
		defer conn.Close()

		tconn := NewTelnetConn(conn, TelnetPolicy{
			TerminalType: telnetTerm,
			EnableEcho:   telnetEcho,
		})

		// Try to get PTY size to drive NAWS (optional but helpful).
		pty, winCh, hasPty := s.Pty()
		if hasPty {
			_ = tconn.NegotiateCommon(int(pty.Window.Width), int(pty.Window.Height))
		} else {
			_ = tconn.NegotiateCommon(0, 0)
		}

		// If we have a PTY, push NAWS updates when window size changes AND server requested NAWS.
		if hasPty {
			go func() {
				for w := range winCh {
					if tconn.remoteWantsNAWS {
						_ = tconn.SendNAWS(int(w.Width), int(w.Height))
					}
				}
			}()
		}

		// Bridge I/O:
		// - SSH -> Telnet (escape IAC bytes)
		// - Telnet -> SSH (strip telnet commands)
		errCh := make(chan error, 2)

		go func() {
			// Copy from SSH to telnet with IAC escaping.
			buf := make([]byte, 4096)
			for {
				n, e := s.Read(buf)
				if n > 0 {
					if _, we := tconn.WriteData(buf[:n]); we != nil {
						errCh <- we
						return
					}
				}
				if e != nil {
					errCh <- e
					return
				}
			}
		}()

		go func() {
			// Copy from telnet to SSH, stripping negotiation.
			buf := make([]byte, 4096)
			for {
				n, e := tconn.ReadData(buf)
				if n > 0 {
					if _, we := s.Write(buf[:n]); we != nil {
						errCh <- we
						return
					}
				}
				if e != nil {
					errCh <- e
					return
				}
			}
		}()

		// Wait for one side to end.
		<-errCh
	}
}

func main() {
	var (
		listenAddr  = flag.String("listen", ":2222", "SSH listen address")
		vspcHost    = flag.String("vspc-host", "127.0.0.1", "VSPC host/IP to connect to")
		basePort    = flag.Int("base-port", 3000, "Base port for numeric selectors (1->base-port)")
		mapFile     = flag.String("map", "", "Optional JSON mapping file: {\"ports\": {\"vm1\":3000, \"vm2\":3001}}")
		hostKeyPath = flag.String("hostkey", "ssh_host_ed25519_key", "Path to SSH host private key (ed25519 recommended)")
		termType    = flag.String("term", "xterm-256color", "TTYPE response (when server requests terminal type)")
		enableEcho  = flag.Bool("telnet-echo", true, "Allow remote ECHO option if offered by VSPC")
	)
	flag.Parse()

	mapping, err := loadMapping(*mapFile)
	if err != nil {
		log.Fatalf("failed to load mapping file: %v", err)
	}

	// Ensure host key exists; if not, refuse with guidance (do not auto-generate silently).
	if _, err := os.Stat(*hostKeyPath); err != nil {
		log.Fatalf("host key not found at %q. Generate one, e.g.: ssh-keygen -t ed25519 -f %s -N \"\"",
			*hostKeyPath, *hostKeyPath)
	}

	server := &gssh.Server{
		Addr:    *listenAddr,
		Handler: handleSession(*vspcHost, *basePort, mapping, *termType, *enableEcho),

		// Keys only by default; implement a proper allow-list in production.
		PasswordHandler: func(ctx gssh.Context, pass string) bool { return false },
		PublicKeyHandler: func(ctx gssh.Context, key gssh.PublicKey) bool {
			// TODO: Replace with allow-list / ACL logic.
			// For example, check key fingerprint and permit only certain selectors.
			return true
		},
	}

	server.SetOption(gssh.HostKeyFile(*hostKeyPath))

	log.Printf("SSH Telnet proxy listening on %s (VSPC=%s, basePort=%d)", *listenAddr, *vspcHost, *basePort)
	log.Fatal(server.ListenAndServe())
}
