# The router image plus what receives its alerts: Postfix with SASL, a Python webhook
# receiver, openssl for the lab CA; and FRR as the BGP and OSPF neighbor.
FROM bgplab-gorouter
RUN apk add --no-cache bash iproute2 curl openssl python3 frr postfix cyrus-sasl cyrus-sasl-login
RUN adduser -D noc && adduser -D oncall
ENTRYPOINT []
