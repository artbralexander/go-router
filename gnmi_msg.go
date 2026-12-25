package main

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The messages of gNMI (gnmi.proto of version 0.8.0) and the framing of gRPC around them,
// written by hand. The writer is telemetry's (pbWriter). Everything read here comes from
// outside: a message is at most as long as the caller says, unpacked too, and a message
// inside another is a slice of it, so nothing here can use more memory than was sent
// times a small factor.

// ---------------------------------------------------------------- gRPC

// Status codes of gRPC that are used here.
const (
	grpcOK, grpcCanceled, grpcInvalid, grpcDeadline     = 0, 1, 3, 4
	grpcNotFound, grpcExists, grpcDenied, grpcExhausted = 5, 6, 7, 8
	grpcPrecondition, grpcAborted, grpcUnimpl           = 9, 10, 12
	grpcInternal, grpcUnavailable, grpcUnauthenticated  = 13, 14, 16
)

// grpcError ends a call.
type grpcError struct {
	Code int
	Msg  string
}

func (e *grpcError) Error() string { return e.Msg }

func grpcErr(code int, f string, a ...any) *grpcError {
	return &grpcError{Code: code, Msg: fmt.Sprintf(f, a...)}
}

// grpcStatus is the status an error of the YANG or configuration code has.
func grpcStatus(err error) *grpcError {
	var g *grpcError
	if errors.As(err, &g) {
		return g
	}
	var y *yError
	if !errors.As(err, &y) {
		return grpcErr(grpcInternal, "%v", err)
	}
	code := grpcInvalid
	switch {
	case y.Tag == "operation-not-supported":
		code = grpcUnimpl
	case y.Code == 403:
		code = grpcDenied
	case y.Code == 404:
		code = grpcNotFound
	case y.Tag == "in-use":
		code = grpcAborted // a lock, or a change on trial: the client may try again
	case y.Code == 409 || y.Code == 412:
		code = grpcPrecondition
	case y.Code == 413:
		code = grpcExhausted
	case y.Code == 503:
		code = grpcUnavailable
	case y.Code >= 500:
		code = grpcInternal
	}
	return &grpcError{Code: code, Msg: y.Msg}
}

// grpcText is a status message as the header carries it: percent-encoded.
func grpcText(s string) string {
	if len(s) > 1000 {
		s = s[:1000]
	}
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; c >= ' ' && c <= '~' && c != '%' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// grpcTimeout reads the header grpc-timeout; 0 for none.
func grpcTimeout(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	unit, ok := map[byte]time.Duration{'H': time.Hour, 'M': time.Minute, 'S': time.Second, 'm': time.Millisecond, 'u': time.Microsecond, 'n': time.Nanosecond}[s[len(s)-1]]
	n, err := strconv.ParseUint(s[:len(s)-1], 10, 32)
	if !ok || err != nil || len(s) > 9 {
		return 0, grpcErr(grpcInvalid, "malformed grpc-timeout")
	}
	if n > uint64(math.MaxInt64/unit) {
		return math.MaxInt64, nil
	}
	return max(time.Duration(n)*unit, 1), nil
}

func grpcFrame(msg []byte) []byte {
	return append(binary.BigEndian.AppendUint32(make([]byte, 1, len(msg)+5), uint32(len(msg))), msg...)
}

// grpcRead reads one message; io.EOF when the client has ended its side. enc is the
// header grpc-encoding. The length is not believed: memory is used as bytes arrive.
func grpcRead(r io.Reader, enc string, limit int) ([]byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err == io.EOF {
		return nil, err
	} else if err != nil {
		return nil, grpcErr(grpcInternal, "the message is cut short")
	}
	n := binary.BigEndian.Uint32(h[1:])
	if uint64(n) > uint64(limit) {
		return nil, grpcErr(grpcExhausted, "the message has %d bytes: at most %d are taken", n, limit)
	}
	if h[0] > 1 {
		return nil, grpcErr(grpcInternal, "malformed message prefix")
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err != nil || len(b) != int(n) {
		return nil, grpcErr(grpcInternal, "the message is cut short")
	}
	if h[0] == 0 {
		return b, nil
	}
	if enc != "gzip" {
		return nil, grpcErr(grpcInternal, "a compressed message without the header grpc-encoding")
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, grpcErr(grpcInternal, "the message is not gzip")
	}
	if b, err = io.ReadAll(io.LimitReader(z, int64(limit)+1)); err != nil {
		return nil, grpcErr(grpcInternal, "the message is not gzip")
	}
	if len(b) > limit {
		return nil, grpcErr(grpcExhausted, "the message has more than %d bytes when unpacked", limit)
	}
	return b, nil
}

// ---------------------------------------------------------------- protocol buffers

type pbField struct {
	num, wire int
	v         uint64
	b         []byte
}

var errPB = grpcErr(grpcInvalid, "the message is not a valid protocol buffer")

// pbEach calls f for each field.
func pbEach(b []byte, f func(pbField) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 || tag>>3 > 1<<29-1 {
			return errPB
		}
		b = b[n:]
		x := pbField{num: int(tag >> 3), wire: int(tag & 7)}
		switch x.wire {
		case 0:
			if x.v, n = binary.Uvarint(b); n <= 0 {
				return errPB
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return errPB
			}
			x.v, b = binary.LittleEndian.Uint64(b), b[8:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return errPB
			}
			x.b, b = b[n:n+int(l)], b[n+int(l):]
		case 5:
			if len(b) < 4 {
				return errPB
			}
			x.v, b = uint64(binary.LittleEndian.Uint32(b)), b[4:]
		default:
			return errPB
		}
		if err := f(x); err != nil {
			return err
		}
	}
	return nil
}

// pbTypes says which wire type the known fields of a message have; others are skipped, as
// protocol buffers want.
type pbTypes map[int]int

func (t pbTypes) each(b []byte, f func(pbField) error) error {
	return pbEach(b, func(x pbField) error {
		w, ok := t[x.num]
		if !ok {
			return nil
		}
		if w != x.wire {
			return errPB
		}
		return f(x)
	})
}

func (x pbField) text() (string, error) {
	if !utf8.Valid(x.b) {
		return "", errPB
	}
	return string(x.b), nil
}

// ---------------------------------------------------------------- paths and values

const (
	gnmiMaxElems = yMaxDepth
	gnmiMaxKeys  = 16
	gnmiMaxPaths = 256  // paths of a Get, subscriptions of a Subscribe
	gnmiMaxOps   = 4096 // operations of a Set
)

type gnmiElem struct {
	Name string
	Keys map[string]string
}

type gnmiPath struct {
	Origin, Target string
	Elem           []gnmiElem
}

func decodeGNMIPath(b []byte) (p gnmiPath, err error) {
	err = pbTypes{1: 2, 2: 2, 3: 2, 4: 2}.each(b, func(x pbField) (err error) {
		switch x.num {
		case 1:
			return grpcErr(grpcInvalid, "the path uses \"element\", which gNMI 0.4 removed: use \"elem\"")
		case 2:
			p.Origin, err = x.text()
		case 4:
			p.Target, err = x.text()
		case 3:
			if len(p.Elem) >= gnmiMaxElems {
				return grpcErr(grpcInvalid, "a path has at most %d elements", gnmiMaxElems)
			}
			var e gnmiElem
			err = pbTypes{1: 2, 2: 2}.each(x.b, func(x pbField) (err error) {
				if x.num == 1 {
					e.Name, err = x.text()
					return err
				}
				var k, v string
				if err = (pbTypes{1: 2, 2: 2}).each(x.b, func(x pbField) (err error) {
					if x.num == 1 {
						k, err = x.text()
					} else {
						v, err = x.text()
					}
					return err
				}); err != nil {
					return err
				}
				if e.Keys == nil {
					e.Keys = map[string]string{}
				}
				if e.Keys[k] = v; len(e.Keys) > gnmiMaxKeys {
					return grpcErr(grpcInvalid, "an element has at most %d keys", gnmiMaxKeys)
				}
				return nil
			})
			p.Elem = append(p.Elem, e)
		}
		return err
	})
	return p, err
}

// encode writes the path; the keys in the order of names, which are the schema's.
func (p gnmiPath) encode() []byte {
	var w pbWriter
	if p.Origin != "" {
		w.string(2, p.Origin)
	}
	for _, e := range p.Elem {
		var names []string
		for k := range e.Keys {
			names = append(names, k)
		}
		w.bytes(3, encodeGNMIElem(e.Name, names, func(k string) string { return e.Keys[k] }))
	}
	if p.Target != "" {
		w.string(4, p.Target)
	}
	return w.b
}

func encodeGNMIElem(name string, keys []string, val func(string) string) []byte {
	var w pbWriter
	w.string(1, name)
	for _, k := range keys {
		var kv pbWriter
		kv.string(1, k)
		kv.string(2, val(k))
		w.bytes(2, kv.b)
	}
	return w.b
}

// gnmiValue is a TypedValue: JSON, or one or more scalars in text form.
type gnmiValue struct {
	Kind   string // json, ietf, scalar or list; "" for none
	JSON   []byte
	Scalar []string
}

func decodeGNMIValue(b []byte, inList bool) (v gnmiValue, err error) {
	scalar := func(s string) { v = gnmiValue{Kind: "scalar", Scalar: []string{s}} }
	err = pbEach(b, func(x pbField) error {
		wire, ok := pbTypes{1: 2, 2: 0, 3: 0, 4: 0, 5: 2, 6: 5, 7: 2, 8: 2, 9: 2, 10: 2, 11: 2, 12: 2, 13: 2, 14: 1}[x.num]
		if !ok {
			return nil
		}
		if wire != x.wire {
			return errPB
		}
		switch x.num {
		case 1:
			s, err := x.text()
			scalar(s)
			return err
		case 2:
			scalar(strconv.FormatInt(int64(x.v), 10))
		case 3:
			scalar(strconv.FormatUint(x.v, 10))
		case 4:
			scalar(strconv.FormatBool(x.v != 0))
		case 6:
			scalar(strconv.FormatFloat(float64(math.Float32frombits(uint32(x.v))), 'f', -1, 32))
		case 14:
			scalar(strconv.FormatFloat(math.Float64frombits(x.v), 'f', -1, 64))
		case 8:
			if inList {
				return grpcErr(grpcInvalid, "a list of values inside a list of values")
			}
			v = gnmiValue{Kind: "list"}
			return pbTypes{1: 2}.each(x.b, func(x pbField) error {
				e, err := decodeGNMIValue(x.b, true)
				if err == nil && e.Kind != "scalar" {
					err = grpcErr(grpcInvalid, "leaflist_val holds something that is not a single value")
				}
				v.Scalar = append(v.Scalar, e.Scalar...)
				return err
			})
		case 10:
			v = gnmiValue{Kind: "json", JSON: x.b}
		case 11:
			v = gnmiValue{Kind: "ietf", JSON: x.b}
		default:
			return grpcErr(grpcUnimpl, "a value must be json_ietf_val, json_val or a scalar: bytes_val, decimal_val, any_val, ascii_val and proto_bytes are not supported")
		}
		return nil
	})
	return v, err
}

// gnmiScalar writes a leaf's value as a TypedValue.
func gnmiScalar(t yType, s string) []byte {
	var w pbWriter
	switch t.Base {
	case "boolean":
		w.uint(4, uint64(yBit(s == "true")))
	case "empty":
		w.uint(4, 1)
	case "uint8", "uint16", "uint32", "uint64":
		u, _ := strconv.ParseUint(s, 10, 64)
		w.uint(3, u)
	case "int", "int8", "int16", "int32", "int64":
		i, _ := strconv.ParseInt(s, 10, 64)
		w.uint(2, uint64(i))
	case "decimal64":
		f, _ := strconv.ParseFloat(s, 64)
		w.double(14, f)
	default:
		w.string(1, s)
	}
	return w.b
}

// ---------------------------------------------------------------- requests

const (
	gnmiJSON, gnmiBytes, gnmiProto, gnmiASCII, gnmiIETF = 0, 1, 2, 3, 4 // Encoding
	gnmiDelete, gnmiReplace, gnmiUpdate                 = 1, 2, 3       // UpdateResult.Operation
	gnmiStream, gnmiOnce, gnmiPoll                      = 0, 1, 2       // SubscriptionList.Mode
	gnmiDefined, gnmiOnChange, gnmiSample               = 0, 1, 2       // SubscriptionMode
)

func gnmiEncoding(v uint64) (int, error) {
	switch v {
	case gnmiJSON, gnmiProto, gnmiIETF:
		return int(v), nil
	}
	return 0, grpcErr(grpcUnimpl, "the encoding must be JSON_IETF, JSON or PROTO")
}

// An extension changes what a request means (commit confirmed, history, depth), so one
// that is not known is refused rather than ignored.
func gnmiNoExtension() error {
	return grpcErr(grpcUnimpl, "gNMI extensions are not supported")
}

func gnmiNoModels() error {
	return grpcErr(grpcUnimpl, "use_models is not supported: the answer has every model that the path selects")
}

func decodeGNMICapabilities(b []byte) error {
	return pbTypes{1: 2}.each(b, func(pbField) error { return gnmiNoExtension() })
}

type gnmiGet struct {
	Prefix   gnmiPath
	Paths    []gnmiPath
	Type     int // 0 all, 1 config, 2 state, 3 operational
	Encoding int
}

func decodeGNMIGet(b []byte) (g gnmiGet, err error) {
	err = pbTypes{1: 2, 2: 2, 3: 0, 5: 0, 6: 2, 7: 2}.each(b, func(x pbField) (err error) {
		switch x.num {
		case 1:
			g.Prefix, err = decodeGNMIPath(x.b)
		case 2:
			if len(g.Paths) >= gnmiMaxPaths {
				return grpcErr(grpcInvalid, "at most %d paths", gnmiMaxPaths)
			}
			var p gnmiPath
			p, err = decodeGNMIPath(x.b)
			g.Paths = append(g.Paths, p)
		case 3:
			if x.v > 3 {
				return grpcErr(grpcInvalid, "there is no data type %d", x.v)
			}
			g.Type = int(x.v)
		case 5:
			g.Encoding, err = gnmiEncoding(x.v)
		case 6:
			err = gnmiNoModels()
		case 7:
			err = gnmiNoExtension()
		}
		return err
	})
	return g, err
}

type gnmiOp struct {
	Op   int
	Path gnmiPath
	Val  gnmiValue
}

type gnmiSet struct {
	Prefix                  gnmiPath
	Delete, Replace, Update []gnmiOp
}

func decodeGNMISet(b []byte) (s gnmiSet, err error) {
	n := 0
	err = pbTypes{1: 2, 2: 2, 3: 2, 4: 2, 5: 2, 6: 2}.each(b, func(x pbField) (err error) {
		if n++; n > gnmiMaxOps {
			return grpcErr(grpcInvalid, "at most %d operations", gnmiMaxOps)
		}
		switch x.num {
		case 1:
			s.Prefix, err = decodeGNMIPath(x.b)
		case 2:
			o := gnmiOp{Op: gnmiDelete}
			o.Path, err = decodeGNMIPath(x.b)
			s.Delete = append(s.Delete, o)
		case 3, 4:
			o := gnmiOp{Op: map[int]int{3: gnmiReplace, 4: gnmiUpdate}[x.num]}
			err = pbTypes{1: 2, 2: 2, 3: 2}.each(x.b, func(x pbField) (err error) {
				switch x.num {
				case 1:
					o.Path, err = decodeGNMIPath(x.b)
				case 2:
					err = grpcErr(grpcInvalid, "the update uses \"value\", which gNMI 0.4 removed: use \"val\"")
				case 3:
					o.Val, err = decodeGNMIValue(x.b, false)
				}
				return err
			})
			if err == nil && o.Val.Kind == "" {
				err = grpcErr(grpcInvalid, "an update without a value")
			}
			if o.Op == gnmiReplace {
				s.Replace = append(s.Replace, o)
			} else {
				s.Update = append(s.Update, o)
			}
		case 5:
			err = gnmiNoExtension()
		case 6:
			err = grpcErr(grpcUnimpl, "union_replace is not supported: use replace")
		}
		return err
	})
	return s, err
}

type gnmiSubscription struct {
	Path                gnmiPath
	Mode                int
	Interval, Heartbeat time.Duration
	Suppress            bool
}

// gnmiSubscribe is one message of the client: a list, or a poll.
type gnmiSubscribe struct {
	Poll        bool
	Prefix      gnmiPath
	Subs        []gnmiSubscription
	Mode        int
	Encoding    int
	UpdatesOnly bool
}

func decodeGNMISubscribe(b []byte) (s gnmiSubscribe, err error) {
	some := false
	err = pbTypes{1: 2, 3: 2, 5: 2}.each(b, func(x pbField) error {
		switch x.num {
		case 3:
			s, some = gnmiSubscribe{Poll: true}, true
			return nil
		case 5:
			return gnmiNoExtension()
		}
		if some {
			return grpcErr(grpcInvalid, "a request holds one subscription list, or a poll")
		}
		some = true
		return pbTypes{1: 2, 2: 2, 5: 0, 7: 2, 8: 0, 9: 0}.each(x.b, func(x pbField) (err error) {
			switch x.num {
			case 1:
				s.Prefix, err = decodeGNMIPath(x.b)
			case 2:
				if len(s.Subs) >= gnmiMaxPaths {
					return grpcErr(grpcInvalid, "at most %d subscriptions", gnmiMaxPaths)
				}
				var u gnmiSubscription
				u, err = decodeGNMISubscription(x.b)
				s.Subs = append(s.Subs, u)
			case 5:
				if x.v > gnmiPoll {
					return grpcErr(grpcInvalid, "there is no subscription mode %d", x.v)
				}
				s.Mode = int(x.v)
			case 7:
				err = gnmiNoModels()
			case 8:
				s.Encoding, err = gnmiEncoding(x.v)
			case 9:
				s.UpdatesOnly = x.v != 0
			}
			return err
		})
	})
	if err == nil && !some {
		err = grpcErr(grpcInvalid, "the request holds neither a subscription list nor a poll")
	}
	return s, err
}

func decodeGNMISubscription(b []byte) (u gnmiSubscription, err error) {
	ns := func(v uint64) time.Duration { return time.Duration(min(v, uint64(366*24*time.Hour))) }
	err = pbTypes{1: 2, 2: 0, 3: 0, 4: 0, 5: 0}.each(b, func(x pbField) (err error) {
		switch x.num {
		case 1:
			u.Path, err = decodeGNMIPath(x.b)
		case 2:
			if x.v > gnmiSample {
				return grpcErr(grpcInvalid, "there is no stream mode %d", x.v)
			}
			u.Mode = int(x.v)
		case 3:
			u.Interval = ns(x.v)
		case 4:
			u.Suppress = x.v != 0
		case 5:
			u.Heartbeat = ns(x.v)
		}
		return err
	})
	return u, err
}
