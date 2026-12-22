package main

// Opaque LSAs (RFC 5250) in the OSPFv2 database. Neighbors with traffic engineering,
// router information or segment routing originate area-scoped (type 10) and AS-scoped
// (type 11) opaque LSAs. This router does not use their contents, but it announces the
// O-bit, so it must store them, pass them on and synchronize them: refusing one in a
// database description would keep the adjacency from ever forming.

const (
	lsaOpaqueArea = 10
	lsaOpaqueAS   = 11
)

func isOpaque(typ uint8) bool { return typ >= lsaOpaqueLink && typ <= lsaOpaqueAS }

// keyArea is the area part of the database key of an LSA of type typ on interface i:
// the interface for link-local LSAs, 0 for AS-wide ones, else the area.
func (i *ospfIface) keyArea(typ uint8) uint32 {
	if typ == lsaOpaqueLink {
		return uint32(i.ifc.Index)
	}
	return scopeKey(typ, i.area)
}

// takes reports whether neighbor n may be sent an LSA of this type: opaque LSAs go only
// to neighbors that set the O-bit in their database descriptions (RFC 5250 section 3.1).
func (n *ospfNbr) takes(typ uint8) bool { return !isOpaque(typ) || n.opaque }
