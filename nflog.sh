#!/bin/sh
# Copy only the packets phonetrace needs to NFLOG group $PT_NFLOG_GROUP:
#   - DNS responses to the peer (from the local AdGuard or any other resolver)
#   - the first packets of each :443 connection (TLS / QUIC ClientHello)
# Usage: nflog.sh add|del
set -eu
PEER=${PT_PEER:-10.0.11.20}
GRP=${PT_NFLOG_GROUP:-7}
WG=${PT_WG_IF:-wg0}

rules() {
    echo "OUTPUT  -o $WG -d $PEER -p udp --sport 53"
    echo "FORWARD -o $WG -d $PEER -p udp --sport 53"
    echo "FORWARD -i $WG -s $PEER -p tcp --dport 443 -m connbytes --connbytes 0:8 --connbytes-dir original --connbytes-mode packets"
    echo "FORWARD -i $WG -s $PEER -p udp --dport 443 -m connbytes --connbytes 0:6 --connbytes-dir original --connbytes-mode packets"
}

rules | while read -r chain spec; do
    # shellcheck disable=SC2086
    case "$1" in
        add) iptables -t mangle -C $chain $spec -j NFLOG --nflog-group "$GRP" 2>/dev/null \
                 || iptables -t mangle -A $chain $spec -j NFLOG --nflog-group "$GRP" ;;
        del) while iptables -t mangle -D $chain $spec -j NFLOG --nflog-group "$GRP" 2>/dev/null; do :; done ;;
        *) echo "usage: $0 add|del" >&2; exit 2 ;;
    esac
done
