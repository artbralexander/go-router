# Prints the lines of a router's log that say it lost a neighbor.
#
# A neighbor that restarts gracefully synchronises its database again (from=Full to=ExStart)
# while this router helps it and keeps its routes: nothing is lost. Without help it is a loss,
# and so is help that ends for any reason but the neighbor's own word that it is done.
# lab_live_test.go runs this on lines that the router's code writes.
function nbr() { return field("proto") " " field("nbr") }
function field(k) {
  return match($0, " " k "=[^ ]*") ? substr($0, RSTART + length(k) + 2, RLENGTH - length(k) - 2) : ""
}
/msg="session down"/ || /msg="neighbor dead"/ || /bfd.*to=Down/ { print; next }
/msg="graceful restart: helping neighbor"/ { helped[nbr()] = 1; next }
/msg="graceful restart: helper mode ended"/ {
  helped[nbr()] = 0
  if ($0 !~ /why="grace LSA flushed"/) print
  next
}
/msg="neighbor state"/ && / from=Full / {
  if (!helped[nbr()] || / to=(Down|Init|2-Way)/) print
}
