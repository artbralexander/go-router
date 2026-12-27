#!/bin/sh
# patch.sh rtrOspf6area.java: the sub-TLV numbers of RFC 8666 instead of RFC 8665's, and the
# LSA that an E-Intra-Area-Prefix-LSA refers to (RFC 8362 section 4.8; freeRtr leaves it zero).
set -e
one() { [ "$(grep -cF "$1" "$f")" = 1 ] || { echo "patch.sh: not found once: $1"; exit 1; }; }
f=$1
one 'buf = rtrOspfSr.putAdj(nei.segrouLab.label);'
one 'buf = rtrOspfSr.putPref(ifc.srIndex, ifc.srPop);'
one 'buf = rtrOspfSr.putPref(ntry.best.segrouIdx, false);'
one 'rtrOspfSr.getPref(tlv, ntry);'
one 'buf2 = new byte[12];'
sed -i \
  -e 's/buf = rtrOspfSr.putAdj(nei.segrouLab.label);/& buf[1] = 5;/' \
  -e 's/buf = rtrOspfSr.putPref(ifc.srIndex, ifc.srPop);/& buf[1] = 4;/' \
  -e 's/buf = rtrOspfSr.putPref(ntry.best.segrouIdx, false);/& buf[1] = 4;/' \
  -e 's/rtrOspfSr.getPref(tlv, ntry);/tlv.valTyp = tlv.valTyp == 4 ? rtrOspfSr.prfPrfSid : tlv.valTyp == rtrOspfSr.prfPrfSid ? 0 : tlv.valTyp; &/' \
  -e 's/buf2 = new byte\[12\];/& buf2[2] = (byte) 0xa0; buf2[3] = 0x21; lower.routerID.toBuffer(buf2, 8);/' "$f"
