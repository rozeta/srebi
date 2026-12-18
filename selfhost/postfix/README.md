# Connecting a Postfix host
These fragments are for a dedicated new Linux mail host whose administrator controls DNS and the operating system. Configure certificates and DKIM signing for the real hostname and mail domains before enabling Internet mail. Merge changes deliberately on existing hosts.

## Direct sender plus incoming Postfix
For local direct delivery with this Postfix host handling only inbound mail, set POSTROOM_INBOUND_ONLY=1 on the Srebi web process. Configure POSTROOM_BRIDGE_KEY and POSTROOM_MX as usual for receipt. Run only the recipient table export and receive pipe. Do not start the poll process in this mode. Legacy Postfix outbound queues are never silently moved to the new sender.

## Where the app runs
A simple personal installation runs Srebi and Postfix on the same always-on host. Bind the web app to loopback (default) and use an SSH port forward to open it from your own browser. The user's browser stores the saved mail. Postfix and the web queue can continue accepting incoming mail while the browser is closed.
```sh
ssh -N -L 4317:127.0.0.1:4317 user@your-smtp-host
```
Open http://127.0.0.1:4317 on your own computer. Use a dedicated port/origin and browser profile for each personal installation.

## Valid recipients and pipe delivery
Deploy the source in /opt/postroom. A dedicated unprivileged postroom service user runs the bridge. Supply POSTROOM_URL and POSTROOM_BRIDGE_KEY through a protected environment file for both the poll service and receive wrapper. The Node app must have the matching key and POSTROOM_MX. Generate the key on the host. Keep it out of DNS, logs and repositories.

In /etc/postfix/main.cf, adapt the following to a fresh dedicated host. The verified receiving domain must not also appear in mydestination, virtual_alias_domains or virtual_mailbox_domains. Keep the actual host's own system domains in mydestination. Use an empty relayhost for direct delivery.
```ini
relayhost =
mynetworks = 127.0.0.0/8 [::1]/128
smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination
relay_domains = hash:/etc/postfix/postroom_domains
relay_recipient_maps = hash:/etc/postfix/postroom_recipients
transport_maps = hash:/etc/postfix/postroom_transport
postroom_destination_recipient_limit = 1
message_size_limit = 36000000
```
Put each verified domain on its own line in postroom_domains with the value OK. In postroom_transport map each verified domain to postroom:. Populate postroom_recipients with the output of python3 /opt/postroom/selfhost/bridge.py recipients. Each line has an exact mailbox and the value OK. Refresh the tables after adding domains or addresses, and run postmap on all three. Build replacements in a staging file on the same filesystem; swap the .db file only after successful export and postmap.

In /etc/postfix/master.cf, add a one-recipient pipe transport.
```
postroom unix - n n - - pipe
  flags=q user=postroom argv=/opt/postroom/receive-postroom ${recipient}
```
Create /opt/postroom/receive-postroom as an executable owned by the system administrator. The trusted shell-format environment file is accessible only to the administrator and mail service account.
```sh
#!/bin/sh
set -a
. /etc/postroom/bridge.env
set +a
exec /usr/bin/python3 /opt/postroom/selfhost/bridge.py receive "$1"
```
Run postfix check, reload Postfix, and supervise python3 /opt/postroom/selfhost/bridge.py poll with the same environment. Select a signing service such as Rspamd and connect its milter to both smtpd_milters and non_smtpd_milters so that locally submitted outgoing messages are signed. Follow the signer's own key provisioning instructions. Publish its per-domain public DKIM key, SPF for the real sending IP, and DMARC. Verify the hostname, PTR and TLS. The app exposes the bridge heartbeat and local Postfix submission outcome. Verify actual acceptance and folder placement at a recipient mailbox you control.
