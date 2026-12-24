package main

// MACsec devices over netlink (include/uapi/linux/if_macsec.h): portable encoders and the
// decoder of what the kernel reports. macsec_linux.go sends them.

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	macsecGenlName = "macsec"
	macsecGenlVer  = 1

	macsecCmdGetTXSC = 0
	macsecCmdAddRXSC = 1
	macsecCmdDelRXSC = 2
	macsecCmdAddTXSA = 4
	macsecCmdDelTXSA = 5
	macsecCmdUpdTXSA = 6
	macsecCmdAddRXSA = 7
	macsecCmdDelRXSA = 8
	macsecCmdUpdRXSA = 9

	macsecAttrIfindex  = 1
	macsecAttrRXSC     = 2
	macsecAttrSA       = 3
	macsecAttrTXSAList = 5
	macsecAttrRXSCList = 6
	macsecAttrTXSCStat = 7
	macsecAttrSecYStat = 8

	macsecRXSCSCI    = 1
	macsecRXSCActive = 2
	macsecRXSCSAs    = 3
	macsecRXSCStats  = 4

	macsecSAAN     = 1
	macsecSAActive = 2
	macsecSAPN     = 3
	macsecSAKey    = 4
	macsecSAKeyID  = 5

	iflaMacsecSCI        = 1
	iflaMacsecCipher     = 4
	iflaMacsecWindow     = 5
	iflaMacsecEncodingSA = 6
	iflaMacsecEncrypt    = 7
	iflaMacsecProtect    = 8
	iflaMacsecIncSCI     = 9
	iflaMacsecReplay     = 12
	iflaMacsecValidation = 13
	macsecValidateStrict = 2
)

func nlU64(v uint64) []byte { return binary.NativeEndian.AppendUint64(nil, v) }

func nlBool(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}

// macsecLinkBody creates a MACsec device on top of link.
func macsecLinkBody(name string, link int, sci macsecSCI, suite uint64, encrypt bool, window int) []byte {
	b := rtattr(ifInfoMsg(0, 0, 0), iflaIfname, append([]byte(name), 0))
	b = rtattr(b, 5, nlU32(uint32(link))) // IFLA_LINK
	d := rtattr(nil, iflaMacsecSCI, sci[:])
	d = rtattr(d, iflaMacsecCipher, nlU64(suite))
	d = rtattr(d, iflaMacsecEncrypt, nlBool(encrypt))
	d = rtattr(d, iflaMacsecProtect, []byte{1})
	d = rtattr(d, iflaMacsecIncSCI, []byte{1})
	d = rtattr(d, iflaMacsecValidation, []byte{macsecValidateStrict})
	d = rtattr(d, iflaMacsecReplay, []byte{1})
	d = rtattr(d, iflaMacsecWindow, nlU32(uint32(window)))
	return macsecLinkInfo(b, d)
}

func macsecLinkInfo(b, data []byte) []byte {
	info := rtattr(nil, iflaInfoKindAttr, []byte("macsec\x00"))
	return rtattr(b, iflaLinkinfo|nlaFNested, rtattr(info, 2|nlaFNested, data)) // IFLA_INFO_DATA
}

// macsecUseSABody chooses the SA that sends.
func macsecUseSABody(index int, an byte) []byte {
	return macsecLinkInfo(ifInfoMsg(index, 0, 0), rtattr(nil, iflaMacsecEncodingSA, []byte{an}))
}

func macsecWindowBody(index, window int) []byte {
	return macsecLinkInfo(ifInfoMsg(index, 0, 0), rtattr(rtattr(nil, iflaMacsecReplay, []byte{1}), iflaMacsecWindow, nlU32(uint32(window))))
}

func macsecHead(cmd uint8, index int) []byte {
	return rtattr(genlHeader(cmd, macsecGenlVer), macsecAttrIfindex, nlU32(uint32(index)))
}

func macsecSCBody(cmd uint8, index int, sci macsecSCI) []byte {
	return rtattr(macsecHead(cmd, index), macsecAttrRXSC|nlaFNested, rtattr(nil, macsecRXSCSCI, sci[:]))
}

// macsecSA is one request about an SA; sci is nil for a transmit SA.
type macsecSA struct {
	an     byte
	active *bool
	pn     uint32 // 0: leave out
	key    []byte
	ki     mkaKI
}

func macsecSABody(cmd uint8, index int, sci *macsecSCI, sa macsecSA) []byte {
	b := macsecHead(cmd, index)
	if sci != nil {
		b = rtattr(b, macsecAttrRXSC|nlaFNested, rtattr(nil, macsecRXSCSCI, sci[:]))
	}
	s := rtattr(nil, macsecSAAN, []byte{sa.an})
	if sa.active != nil {
		s = rtattr(s, macsecSAActive, nlBool(*sa.active))
	}
	if sa.pn != 0 {
		s = rtattr(s, macsecSAPN, nlU32(sa.pn))
	}
	if sa.key != nil {
		s = rtattr(rtattr(s, macsecSAKey, sa.key), macsecSAKeyID, sa.ki.bytes())
	}
	return rtattr(b, macsecAttrSA|nlaFNested, s)
}

// MACsecCounters are the kernel's counters of a port.
type MACsecCounters struct {
	OutEncrypted    uint64 `json:"out_packets_encrypted"`
	OutOctets       uint64 `json:"out_octets_encrypted"`
	OutTooLong      uint64 `json:"out_packets_too_long"`
	InOK            uint64 `json:"in_packets_ok"`
	InOctets        uint64 `json:"in_octets_decrypted"`
	InNotValid      uint64 `json:"in_packets_not_valid"`
	InLate          uint64 `json:"in_packets_late"`
	InNoTag         uint64 `json:"in_packets_no_tag"`
	InBadTag        uint64 `json:"in_packets_bad_tag"`
	InUnknownSCI    uint64 `json:"in_packets_unknown_sci"`
	InNoKey         uint64 `json:"in_packets_not_using_sa"`
	RefusedPlainIn  uint64 `json:"in_packets_unencrypted_refused"`
	RefusedPlainOut uint64 `json:"out_packets_refused_while_not_secured"`
}

// macsecDevState is a device as the kernel reports it.
type macsecDevState struct {
	Counters MACsecCounters
	TX       map[byte]uint32 // next packet number per SA
	RX       map[macsecSCI]map[byte]uint32
}

func (s *macsecDevState) pn(an byte) (n uint64) {
	n = uint64(s.TX[an])
	for _, m := range s.RX {
		n = max(n, uint64(m[an]))
	}
	return n
}

// macsecParseDump finds one device in the messages of a dump. ok is false when it is not
// there.
func macsecParseDump(bodies [][]byte, index int) (st macsecDevState, ok bool, err error) {
	defer recoverInput("macsec netlink", &err)
	st = macsecDevState{TX: map[byte]uint32{}, RX: map[macsecSCI]map[byte]uint32{}}
	u64 := func(b []byte) uint64 {
		if len(b) < 8 {
			return 0
		}
		return binary.NativeEndian.Uint64(b)
	}
	sas := func(b []byte, into map[byte]uint32) error {
		l, err := nlAttrList(b)
		if err != nil {
			return err
		}
		for _, x := range l {
			at, err := nlAttrList(x.Data)
			if err != nil {
				return err
			}
			an, pn := byte(0), uint32(0)
			for _, a := range at {
				switch {
				case a.Type == macsecSAAN && len(a.Data) > 0:
					an = a.Data[0]
				case a.Type == macsecSAPN && len(a.Data) >= 4:
					pn = binary.NativeEndian.Uint32(a.Data)
				}
			}
			into[an] = pn
		}
		return nil
	}
	stats := func(b []byte, into map[uint16]*uint64) error {
		l, err := nlAttrList(b)
		for _, a := range l {
			if p := into[a.Type]; p != nil {
				*p += u64(a.Data)
			}
		}
		return err
	}
	c := &st.Counters
	for _, body := range bodies {
		if len(body) < 4 {
			return st, false, errors.New("macsec: short reply")
		}
		attrs, err := nlAttrList(body[4:])
		if err != nil {
			return st, false, err
		}
		if len(attrs) == 0 || attrs[0].Type != macsecAttrIfindex || len(attrs[0].Data) < 4 || int(binary.NativeEndian.Uint32(attrs[0].Data)) != index {
			continue
		}
		ok = true
		for _, a := range attrs {
			switch a.Type {
			case macsecAttrTXSAList:
				err = sas(a.Data, st.TX)
			case macsecAttrTXSCStat:
				err = stats(a.Data, map[uint16]*uint64{2: &c.OutEncrypted, 4: &c.OutOctets})
			case macsecAttrSecYStat:
				err = stats(a.Data, map[uint16]*uint64{3: &c.OutTooLong, 4: &c.InNoTag, 5: &c.InBadTag, 6: &c.InUnknownSCI, 7: &c.InUnknownSCI})
			case macsecAttrRXSCList:
				var scs []nlAttr
				if scs, err = nlAttrList(a.Data); err != nil {
					return st, false, err
				}
				for _, sc := range scs {
					at, err := nlAttrList(sc.Data)
					if err != nil {
						return st, false, err
					}
					var sci macsecSCI
					m := map[byte]uint32{}
					for _, x := range at {
						switch x.Type {
						case macsecRXSCSCI:
							copy(sci[:], x.Data)
						case macsecRXSCSAs:
							err = sas(x.Data, m)
						case macsecRXSCStats:
							err = stats(x.Data, map[uint16]*uint64{1: &c.InOctets, 2: &c.InOctets, 5: &c.InOK, 7: &c.InLate, 8: &c.InNotValid, 9: &c.InNoKey, 10: &c.InNoKey})
						}
						if err != nil {
							return st, false, err
						}
					}
					st.RX[sci] = m
				}
			}
			if err != nil {
				return st, false, fmt.Errorf("macsec: %w", err)
			}
		}
	}
	return st, ok, nil
}
