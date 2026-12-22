#!/bin/bash
# test-install.sh <image>...   Install the built package into a clean container
# of each distro and prove it works: postinst, key, manifest, own clamd with the
# shared signature DB, EICAR caught and quarantined, inventory verify.
# test-install.sh --fetch-db   download signatures once (with Lguard's own freshclam)
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
VER=$(cat "$here/stage/VERSION")
DB=$here/cache/clamdb; mkdir -p "$DB"

inner_common='
set -e
mkdir -p /run/lguard-clamd && chown lguard-clamav:lguard /run/lguard-clamd && chmod 750 /run/lguard-clamd
cp /db/*.c?d /db/*.sign /var/lib/lguard/clamav/ && chown lguard-clamav:lguard /var/lib/lguard/clamav/*
runuser -u lguard-clamav -- /opt/lguard/clamav/sbin/clamd --config-file=/etc/lguard/clamd.conf --foreground=false
for i in $(seq 1 90); do [ -S /run/lguard-clamd/clamd.sock ] && break; sleep 2; done
printf "X5O!P%%@AP[4\\\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*" > /root/eicar.com
# a film library (programs are quarantined) and a downloads folder (programs
# are normal there; only a name that pretends is quarantined)
mkdir -p /srv/plex/Film /srv/downloads && printf "MZ\x90\x00junk" > /srv/plex/Film/Codec.exe
printf "MZ\x90\x00junk" > /srv/downloads/setup.exe && printf "MZ\x90\x00junk" > /srv/downloads/Movie.mp4.exe
echo "categories = { plex = [\"/srv/plex\"], downloads = [\"/srv/downloads\"] }" >> /etc/lguard/lguard.toml
lguard scan /root/eicar.com /srv/plex /srv/downloads /etc/hostname || true
echo "--- status"; lguard status
echo "--- verify"; lguard verify
echo "--- quarantine"; lguard quarantine list
# the first full scan of a machine says that it runs at the ordinary priority; the next one does not
echo "--- first full scan"; lguard sweep 2>&1 | grep -E "^sweep:" | cut -c1-110 > /tmp/sweep1.log; cat /tmp/sweep1.log
lguard sweep 2>&1 | grep -E "^sweep:" | cut -c1-110 > /tmp/sweep2.log
grep -q "first full scan" /tmp/sweep1.log && ! grep -q "first full scan" /tmp/sweep2.log && echo "first scan: told apart" > /tmp/first.ok
test ! -e /root/eicar.com && test ! -e /srv/plex/Film/Codec.exe && test ! -e /srv/downloads/Movie.mp4.exe \
  && test -e /srv/downloads/setup.exe && test -e /tmp/first.ok && echo "RESULT: OK"
'

smoke_common='
set -e
lguard status >/dev/null 2>&1 || true
lguard verify
/opt/lguard/clamav/bin/clamscan --version
lguard scan /etc/hostname >/dev/null 2>&1 || true      # no signatures here: must not crash
QT_QPA_PLATFORM=offscreen timeout 90 lguard-gui --demo --screenshot /tmp/shots >/dev/null 2>&1 || true
n=$(ls /tmp/shots 2>/dev/null | wc -l); echo "app pages rendered: $n"
test "$n" -ge 10 && echo "RESULT: OK"
'
SMOKE=0; GUI_DEB=""; GUI_RPM=""
if [ "${1:-}" = "--smoke" ]; then
  SMOKE=1; shift
  GUI_DEB="/out/lguard-gui_${VER}_amd64.deb"; GUI_RPM="/out/lguard-gui-${VER}-1.x86_64.rpm"
fi

if [ "${1:-}" = "--fetch-db" ]; then
  podman run --rm -v "$here/out:/out:ro,Z" -v "$DB:/var/lib/lguard/clamav:Z" docker.io/library/oraclelinux:8 bash -c "
    dnf -y -q install /out/lguard-$VER-1.x86_64.rpm >/dev/null 2>&1; chmod 711 /var/lib/lguard
    chown -R lguard-clamav:lguard /var/lib/lguard/clamav
    /opt/lguard/bin/lguard-freshclam --stdout --foreground 2>&1 | tail -5
    chown -R $(id -u):$(id -g) /var/lib/lguard/clamav"
  ls -l "$DB"; exit 0
fi

for img in "$@"; do
  echo "################ $img"
  case "$img" in
    *debian*|*ubuntu*)
      prep='export DEBIAN_FRONTEND=noninteractive
            if grep -qs "buster" /etc/os-release; then
              printf "deb http://archive.debian.org/debian buster main\ndeb http://archive.debian.org/debian-security buster/updates main\n" > /etc/apt/sources.list; fi
            apt-get -qq update >/dev/null && apt-get -qq install -y /out/lguard_'"$VER"'_amd64.deb '"$GUI_DEB"' >/tmp/inst.log 2>&1 || { tail -20 /tmp/inst.log; exit 1; }
            grep -iE "lguard|manifest" /tmp/inst.log | tail -5' ;;
    *)
      prep='dnf -y -q install /out/lguard-'"$VER"'-1.x86_64.rpm '"$GUI_RPM"' >/tmp/inst.log 2>&1 || { tail -20 /tmp/inst.log; exit 1; }
            grep -iE "lguard|manifest" /tmp/inst.log | tail -5' ;;
  esac
  podman run --rm -v "$here/out:/out:ro,Z" -v "$DB:/db:ro,Z" "$img" bash -c "
    $prep
    echo \"glibc: \$(ldd --version | head -1)\"
    echo \"key: \$(ls /var/lib/lguard/ | tr '\n' ' ')\"
    $([ $SMOKE = 1 ] && echo "$smoke_common" || echo "$inner_common")" 2>&1 | tail -40 | tee /tmp/lguard-test.log
  grep -q "RESULT: OK" /tmp/lguard-test.log || { echo "FAILED on $img"; failed=1; }
done
exit ${failed:-0}
