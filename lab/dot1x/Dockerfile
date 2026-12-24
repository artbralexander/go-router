# The port access control lab's image: the router image plus wpa_supplicant (the hosts) and
# FreeRADIUS (the server, and radclient for CoA).
FROM bgplab-gorouter
RUN apk add --no-cache freeradius freeradius-eap freeradius-utils wpa_supplicant openssl
