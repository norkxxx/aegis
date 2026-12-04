#!/bin/sh
set -eu
export AEGIS_ZONE="${AEGIS_ZONE:-aega}" AEGIS_REG_DB=/state/jobs.db AEGIS_ADMIN_PUB=/keys/admin.pub
: "${AEGIS_MAIL_IP:?set the address reachable from the devices}"
case "$AEGIS_ZONE" in *[!a-z0-9.-]*|'') exit 2;; esac
if [ "${1:-}" = dns ]; then
    exec pdns_server --launch=pipe --pipe-command=/opt/aegis/mail/dns_backend.py --pipe-abi-version=1 \
      --cache-ttl=0 --query-cache-ttl=0 --negquery-cache-ttl=0 --local-address=0.0.0.0 --daemon=no --guardian=no
fi
test -r /keys/admin.pub && test -r /keys/tls.pem && test -r /keys/tls.key
install -d -o aegisreg -g aegisread -m 0750 /state
touch "$AEGIS_REG_DB"
chown aegisreg:aegisread "$AEGIS_REG_DB"; chmod 0640 "$AEGIS_REG_DB"
setfacl -m u:pdns:rx,u:postfix:rx /state
setfacl -m u:pdns:r,u:postfix:r "$AEGIS_REG_DB"
cd /opt/aegis/mail
runuser -u aegisreg -- python3 -c 'from gateway import db; db().close()'
case "${1:-}" in
 api)
    install -d -o aegisreg -g aegisread -m 0700 /run/aegis
    install -o aegisreg -g aegisread -m 0400 /operator/registration-signing.asc /run/aegis/
    if [ -f /operator/registration-signing.asc.pass ]; then
        install -o aegisreg -g aegisread -m 0400 /operator/registration-signing.asc.pass /run/aegis/
    fi
    runuser -u aegisreg -- python3 -c 'from gateway import signed_root,Path; signed_root(Path("/keys/admin.pub").read_bytes())'
    runuser -u aegisreg -- python3 gateway.py serve &
    exec nginx -c /opt/aegis/mail/nginx.conf -g 'daemon off;' ;;
 smtp)
    postconf -e "myhostname=mail.$AEGIS_ZONE" 'mydestination=localhost' 'mynetworks=127.0.0.0/8' \
      'smtpd_relay_restrictions=permit_mynetworks,reject_unauth_destination' 'inet_protocols=ipv4' \
      'virtual_mailbox_domains=proxy:sqlite:/etc/postfix/reg-domains.cf' \
      'virtual_mailbox_maps=proxy:sqlite:/etc/postfix/reg-users.cf' 'virtual_transport=aegis:' \
      'message_size_limit=262144' 'aegis_destination_recipient_limit=1' \
      'smtpd_tls_security_level=may' 'smtpd_tls_cert_file=/keys/tls.pem' 'smtpd_tls_key_file=/keys/tls.key' \
      'smtp_tls_security_level=may'
    printf 'dbpath = /state/jobs.db\nquery = SELECT 1 FROM jobs WHERE route || '\''.%s'\'' = '\''%%s'\''\n' "$AEGIS_ZONE" > /etc/postfix/reg-domains.cf
    printf 'dbpath = /state/jobs.db\nquery = SELECT 1 FROM jobs WHERE '\''cert@'\'' || route || '\''.%s'\'' = '\''%%s'\''\n' "$AEGIS_ZONE" > /etc/postfix/reg-users.cf
    postconf -M "aegis/unix=aegis unix - n n - - pipe flags=Rq user=aegisreg argv=/usr/bin/env AEGIS_ZONE=$AEGIS_ZONE AEGIS_REG_DB=/state/jobs.db AEGIS_ADMIN_PUB=/keys/admin.pub /usr/bin/python3 /opt/aegis/mail/gateway.py receive \$recipient"
    exec postfix start-fg ;;
 *) exit 2 ;;
esac
