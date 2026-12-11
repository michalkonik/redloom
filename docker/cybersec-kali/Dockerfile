# cybersec-kali: isolated root/raw-socket security assessment container.
# Build: docker build -t cybersec-kali -f docker/cybersec-kali/Dockerfile docker/cybersec-kali/
# Run:   docker/cybersec-kali/kali-run <cmd>  (cgroup mem_limit + pids_limit enforced)

FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap arp-scan avahi-utils net-tools iputils-ping dnsutils tcpdump netcat-openbsd \
    hcxdumptool hcxtools wifite aircrack-ng reaver bully hashcat john \
    bettercap smbmap cifs-utils nfs-common \
    sqlmap commix whatweb wafw00f testssl.sh \
    mariadb-client postgresql-client redis-tools sqlite3 ldap-utils \
    binwalk lynis \
    seclists wordlists \
    python3 python3-pip git curl wget unzip ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /tools
CMD ["bash"]
