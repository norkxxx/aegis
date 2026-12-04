FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    postfix postfix-sqlite pdns-server pdns-backend-pipe nginx-light python3 ca-certificates sqlite3 acl \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd -r aegisread && useradd --system -g aegisread -M aegisreg && usermod -aG aegisread pdns && usermod -aG aegisread postfix
COPY mail/ /opt/aegis/mail/
COPY lib/libaegispgp.so /usr/local/lib/libaegispgp.so
RUN ldconfig
COPY bin/aegis-mail-signer /opt/aegis/bin/aegis-mail-signer
COPY bin/aegis-registration-check /opt/aegis/bin/aegis-registration-check
RUN chmod 755 /opt/aegis/mail/*.py /opt/aegis/mail/start.sh
ENTRYPOINT ["/opt/aegis/mail/start.sh"]
