package main

// TACACS+ client (RFC 8907): one TCP connection per exchange (no single-connection
// mode), ASCII login by default or PAP, shell authorization and accounting.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// tacConn is one TACACS+ session on its own connection.
type tacConn struct {
	c       net.Conn
	key     []byte
	session uint32
	seq     byte
	version byte
}

func (e *aaaEngine) tacOpen(ctx context.Context, g AAAGroup, s TacacsServer, version byte) (*tacConn, error) {
	addr, _ := netip.ParseAddr(s.Address)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.timeout())*time.Second)
	defer cancel()
	c, err := e.dial(ctx, "tcp", g, e.cfg.source(g), netip.AddrPortFrom(addr, uint16(s.port())))
	if err != nil {
		return nil, err
	}
	var sid [4]byte
	if _, err := rand.Read(sid[:]); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(time.Duration(s.timeout()) * time.Second))
	return &tacConn{c: c, key: []byte(s.Key), session: binary.BigEndian.Uint32(sid[:]), version: version}, nil
}

// exchange sends a body and reads the reply's body.
func (t *tacConn) exchange(typ byte, body []byte) ([]byte, error) {
	t.seq++
	h := tacHeader{Version: t.version, Type: typ, Seq: t.seq, Session: t.session}
	if _, err := t.c.Write(tacPacket(h, t.key, body)); err != nil {
		return nil, err
	}
	hb := make([]byte, tacHeaderLen)
	if _, err := io.ReadFull(t.c, hb); err != nil {
		return nil, err
	}
	rh, err := parseTacHeader(hb)
	if err != nil {
		return nil, err
	}
	if rh.Session != t.session || rh.Seq != t.seq+1 || rh.Type != typ {
		return nil, errors.New("tacacs+ reply does not belong to this session")
	}
	t.seq = rh.Seq
	rb := make([]byte, rh.Length)
	if _, err := io.ReadFull(t.c, rb); err != nil {
		return nil, err
	}
	if rh.Flags&tacFlagUnencypted != 0 && len(t.key) > 0 {
		return nil, errors.New("tacacs+ server answered unobfuscated (key not configured on the server?)")
	}
	return tacObfuscate(rh, t.key, rb), nil
}

func (e *aaaEngine) tacNote(s TacacsServer, start time.Time, err error, f func(st *aaaServerStats)) {
	e.note("tacacs "+s.Name, func(st *aaaServerStats) {
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				st.Timeouts++
			} else {
				st.Errors++
			}
			st.LastError = err.Error()
			return
		}
		st.LastRTT, st.LastAnswer = e.now().Sub(start), e.now()
		if f != nil {
			f(st)
		}
	})
}

// tacacsLogin authenticates with ASCII login (or PAP when the server is so configured).
// A garbled reply (wrong key) is an error, so the next server or method is tried.
func (e *aaaEngine) tacacsLogin(ctx context.Context, g AAAGroup, s TacacsServer, q aaaRequest) (r aaaResult, err error) {
	start := e.now()
	e.note("tacacs "+s.Name, func(st *aaaServerStats) { st.Requests++ })
	defer func() {
		e.tacNote(s, start, err, func(st *aaaServerStats) {
			if r.OK {
				st.Accepts++
			} else {
				st.Rejects++
			}
		})
	}()
	pap := s.Login == "pap"
	version := byte(tacVersion)
	if pap {
		version = tacVersionOne
	}
	t, err := e.tacOpen(ctx, g, s, version)
	if err != nil {
		return r, err
	}
	defer t.c.Close()
	typ, data := byte(tacAuthenASCII), []byte(nil)
	if pap {
		typ, data = tacAuthenPAP, []byte(q.Pass)
	}
	body := tacAuthenStart(1, typ, q.User, q.Port, q.Remote, data)
	for range 5 {
		rb, err := t.exchange(tacAuthen, body)
		if err != nil {
			return r, err
		}
		rep, err := parseTacAuthenReply(rb)
		if err != nil {
			return r, fmt.Errorf("garbled reply (wrong key?): %w", err)
		}
		switch rep.Status {
		case tacAuthenPass:
			return aaaResult{OK: true, Msg: rep.Msg}, nil
		case tacAuthenFail:
			return aaaResult{Msg: rep.Msg}, nil
		case tacAuthenGetPass, tacAuthenGetData:
			body = tacAuthenContinue([]byte(q.Pass), 0)
		case tacAuthenGetUser:
			body = tacAuthenContinue([]byte(q.User), 0)
		default:
			return r, fmt.Errorf("authentication status %#x %s", rep.Status, rep.Msg)
		}
	}
	return r, errors.New("tacacs+ login did not finish")
}

func (e *aaaEngine) tacacsAuthor(ctx context.Context, g AAAGroup, s TacacsServer, q aaaRequest, args []string) (resp tacAuthorResponse, err error) {
	start := e.now()
	e.note("tacacs "+s.Name, func(st *aaaServerStats) { st.Requests++ })
	defer func() {
		e.tacNote(s, start, err, func(st *aaaServerStats) {
			if resp.Status == tacAuthorPassAdd || resp.Status == tacAuthorPassRepl {
				st.Accepts++
			} else {
				st.Rejects++
			}
		})
	}()
	t, err := e.tacOpen(ctx, g, s, tacVersion)
	if err != nil {
		return resp, err
	}
	defer t.c.Close()
	rb, err := t.exchange(tacAuthor, tacAuthorRequest(tacMethodFor(q.AuthMethod), byte(q.Priv), tacAuthenASCII, q.User, q.Port, q.Remote, args))
	if err != nil {
		return resp, err
	}
	resp, err = parseTacAuthorResponse(rb)
	if err != nil {
		return resp, fmt.Errorf("garbled reply (wrong key?): %w", err)
	}
	return resp, nil
}

// tacMethodFor is authen_method: how the user was authenticated.
func tacMethodFor(m string) byte {
	switch {
	case m == "local", m == "ssh":
		return tacMethodLocal
	case m == "":
		return tacMethodNone
	}
	return tacMethodTACACS
}

func (e *aaaEngine) tacacsAccount(ctx context.Context, g AAAGroup, s TacacsServer, q aaaRequest, rec aaaRecord) (err error) {
	start := e.now()
	e.note("tacacs "+s.Name, func(st *aaaServerStats) { st.AcctRequests++ })
	defer func() { e.tacNote(s, start, err, func(st *aaaServerStats) { st.AcctResponses++ }) }()
	t, err := e.tacOpen(ctx, g, s, tacVersion)
	if err != nil {
		return err
	}
	defer t.c.Close()
	flags := byte(tacAcctStop)
	args := []string{"task_id=" + strconv.Itoa(int(rec.Task)), "timezone=UTC", "service=shell"}
	if rec.Start {
		flags = tacAcctStart
		args = append(args, "start_time="+strconv.FormatInt(rec.Begin.Unix(), 10))
	} else {
		args = append(args, "stop_time="+strconv.FormatInt(e.now().Unix(), 10),
			"elapsed_time="+strconv.Itoa(int(e.now().Sub(rec.Begin)/time.Second)))
	}
	priv := q.Priv
	if rec.Cmd != "" {
		priv = rec.Level
		args = append(args, "priv-lvl="+strconv.Itoa(rec.Level), "cmd="+rec.Cmd+" <cr>")
	}
	rb, err := t.exchange(tacAcct, tacAcctRequest(flags, tacMethodFor(q.AuthMethod), byte(priv), tacAuthenASCII, q.User, q.Port, q.Remote, args))
	if err != nil {
		return err
	}
	rep, err := parseTacAcctReply(rb)
	if err != nil {
		return fmt.Errorf("garbled reply (wrong key?): %w", err)
	}
	if rep.Status != tacAcctSuccess {
		return fmt.Errorf("accounting status %#x %s", rep.Status, rep.Msg)
	}
	return nil
}
