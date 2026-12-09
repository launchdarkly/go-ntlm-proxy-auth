#!/bin/sh
# Provisions a Samba AD domain, creates the test accounts, then runs Squid in the foreground.
set -eu

DOMAIN=${NTLM_DOMAIN:-CORP}
REALM=${NTLM_REALM:-CORP.EXAMPLE}
USER=${NTLM_USER:-alice}
PASSWORD=${NTLM_PASSWORD:-Pa55w0rd!}

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
    samba-tool domain provision --realm="$REALM" --domain="$DOMAIN" \
        --server-role=dc --dns-backend=NONE --adminpass="Adm1n-$PASSWORD" \
        --option="ntlm auth = mschapv2-and-ntlmv2-only" \
        --option="vfs objects = dfs_samba4 acl_xattr xattr_tdb" >/dev/null
    # xattr_tdb keeps sysvol ACLs in a database instead of security.* extended attributes,
    # which an unprivileged container cannot set.
    samba-tool user create "$USER" "$PASSWORD" >/dev/null
    # The password must not expire or need changing before first use.
    samba-tool user setexpiry "$USER" --noexpiry >/dev/null
fi

samba --foreground --no-process-group &

# Wait until winbind answers, which ntlm_auth needs.
i=0
until wbinfo -p >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -gt 60 ]; then
        echo "winbind did not start" >&2
        exit 1
    fi
    sleep 1
done

# Squid runs its helpers as the proxy user, which needs the winbind privileged pipe.
chgrp proxy /var/lib/samba/winbindd_privileged
chmod 0750 /var/lib/samba/winbindd_privileged

touch /var/log/squid/access.log /var/log/squid/cache.log
chown proxy:proxy /var/log/squid/access.log /var/log/squid/cache.log
tail -F /var/log/squid/access.log /var/log/squid/cache.log &

echo "ntlm proxy ready: domain $DOMAIN, user $USER"
exec squid -N -d 1 -f /etc/squid/squid.conf
