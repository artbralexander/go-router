# The QA image plus FreeRADIUS, for the management VRF + AAA scenario (mgmt-aaa.sh).
FROM bgplab-qa
RUN apk add --no-cache freeradius freeradius-utils
