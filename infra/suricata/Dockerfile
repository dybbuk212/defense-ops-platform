# Image du shipper eve (profil compose `sensor`) : python + tshark.
# tshark a besoin de CAP_NET_RAW au runtime (cap_add côté compose) ;
# l'utilisateur shipper n'a pas de shell.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends tshark \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd -r shipper \
 && useradd -r -g shipper -s /usr/sbin/nologin shipper \
 && mkdir -p /var/lib/defensecompliance/pcap-vault \
 && chown -R shipper:shipper /var/lib/defensecompliance

COPY eve-hmac-shipper.py /usr/local/bin/eve-hmac-shipper.py

USER shipper
ENTRYPOINT ["python3", "/usr/local/bin/eve-hmac-shipper.py"]
