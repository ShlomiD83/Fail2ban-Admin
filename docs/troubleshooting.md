# Troubleshooting

What the panel's messages mean and how to get back in. The commands assume the panel's container is called
`fail2ban-admin` and its secrets are files in `./secrets` (see [Secrets in files](../README.md#secrets-in-files));
change the names to yours.

- [Can't sign in](#cant-sign-in)
- [The panel won't start](#the-panel-wont-start)
- [Signed in, but Fail2ban can't be reached](#signed-in-but-fail2ban-cant-be-reached)

## Can't sign in

A passkey, if you have one, skips the password and the code: use **Sign in with a passkey** to get in, then
look at the admin log, whose "Sign-in failed" entries say which step failed.

### "Invalid credentials."

The user name or the password didn't match; the panel doesn't say which.

1. **The user name** is compared exactly, capitals included: it's `ADMIN_USER` (`admin` if unset). Phones
   like to capitalise the first letter, and a password manager may fill an old entry.
2. **The password**: test it against the hash the panel uses, without the sign-in form. It asks for the
   password without showing it and prints `True` when it matches:

   ```sh
   docker exec -it fail2ban-admin python -c "import getpass; from argon2 import PasswordHasher; h = open('/run/secrets/admin_password_hash').read().strip(); print(PasswordHasher().verify(h, getpass.getpass()))"
   ```

   - `True`: the password is right, so it's the user name.
   - `VerifyMismatchError`: the hash belongs to a different password. Set a new one (below).
   - `Decoding failed` or `InvalidHashError`: the hash itself is broken. Since 2026.12.04-2049 the panel
     refuses to start with a broken hash and says why, so you'd see it in the log instead.

   With `ADMIN_PASSWORD` (plain) instead of a hash, compare it with the compose file.

Stop trying the form meanwhile: five failures lock sign-in for 15 minutes (see below).

**Set a new password.** Write a new hash straight into the file, then restart the panel (it reads secrets
only when it starts). The password stays off the screen, and nothing but the hash ends up in the file:

```sh
read -rs p && printf '%s' "$p" | docker run --rm -i --entrypoint /usr/bin/python romekd/fail2ban-admin:latest \
  -c 'import sys; from argon2 import PasswordHasher; print(PasswordHasher().hash(sys.stdin.read()))' \
  | sudo tee secrets/admin_password_hash > /dev/null; unset p
docker restart fail2ban-admin
```

`tee` overwrites the file in place, so its owner and mode stay as they were. Don't use `docker exec -it` with
a password prompt and redirect its output into the file: with `-t` the prompt goes into the same stream and
ends up in the file.

### "Too many failed attempts. Try again in 15 minutes."

Five failed sign-ins (password, code or passkey) from one address lock that address for 15 minutes. Behind a
reverse proxy, every visitor may count as the proxy's address, so one person's failures lock everyone out.
Wait 15 minutes, or restart the panel, which clears the count:

```sh
docker restart fail2ban-admin
```

### "That code didn't work. Check the code and your phone's clock."

The password was right; the 6-digit code wasn't. Codes change every 30 seconds and each works once, so wait
for a fresh one. If fresh codes keep failing, compare the server's clock with your phone's (`date` on the
host): more than about 30 seconds apart and the codes won't match.

### "Sign-in expired. Start again."

More than 5 minutes passed between the password and the code. Start again from the password.

### "Password sign-in is disabled. Use a passkey."

`ADMIN_PASSKEY_ONLY` is on and a trusted passkey exists. Without the passkey: remove `ADMIN_PASSKEY_ONLY`
from the compose file and redeploy.

### "Your session expired, so that action was not carried out."

The browser didn't send back the panel's cookie. Reload the sign-in page and try again. If it keeps
happening, see the next section.

### A yellow note: "This page is open over plain http…"

`COOKIE_SECURE` is on (the default), so the cookie is only sent over HTTPS and signing in over
`http://<address>:<port>` can't work. Open the panel over HTTPS, or, on a trusted local network only, set
`COOKIE_SECURE=false`.

### No passkey button, or a passkey that's "not trusted"

- No button: passkeys need `ADMIN_RP_ID` and `ADMIN_ORIGIN`, the site must be open on exactly that HTTPS
  address, and at least one trusted passkey must be registered (on the Security page).
- "Not trusted": stored passkeys are signed with `SECRET_KEY`. After `SECRET_KEY` changes, or if the passkey
  file was changed outside the panel, they show as not trusted and can't be used. Put the old `SECRET_KEY`
  back, or sign in with the password and click **Trust** on the Security page for the ones you recognise.

### Signed out on every device

That's by design: signing out ends every session, on every device. Sign in again.

## The panel won't start

When a setting is wrong the panel stops with a message instead of starting. Read it with:

```sh
docker logs --tail 20 fail2ban-admin
```

| Message | Fix |
|---|---|
| `The password hash in … isn't a valid argon2 hash: it has more than one line` | Something besides the hash got into the file, often a password prompt. Keep only the line that starts with `$argon2`, or [set a new password](#invalid-credentials). |
| `… it has doubled $$ signs` | In a file write each `$` once; only compose YAML needs `$$`. |
| `… it's in quotes` / `… it contains spaces` | Remove the quotes or spaces from the hash. |
| `… doesn't start with $argon2` | Not a hash at all, or compose ate the `$` signs. Use `ADMIN_PASSWORD_HASH_FILE`. |
| `… argon2 can't read it` | The hash is damaged. [Set a new password](#invalid-credentials). |
| `Cannot read X_FILE '…': Permission denied` | The panel's user (`user:` in compose) must be able to read the file: `sudo chown <PUID>:<PGID>` it and `chmod 600`. |
| `X_FILE '…' is empty.` | Put the value in the file. |
| `Set ADMIN_PASSWORD or ADMIN_PASSWORD_HASH` | Neither is set (check the `_FILE` path and the `secrets:` lines). |
| `ADMIN_PASSWORD is still the example value` | Choose your own password; better, use `ADMIN_PASSWORD_HASH_FILE`. |
| `SECRET_KEY is still the example value` | `openssl rand -hex 32` into the `SECRET_KEY` file or variable. If you use passkeys, see the note on `SECRET_KEY` above. |
| `Passkeys are on (ADMIN_RP_ID is set) but SECRET_KEY is not` | Set `SECRET_KEY` (or `SECRET_KEY_FILE`). |
| `ADMIN_TOTP_SECRET is not a valid base32 secret` | Generate one on the Security page, or remove the variable to turn the code step off. |

A warning in the log, `COOKIE_SECURE='…' isn't true or false`, doesn't stop the panel: it keeps the cookie
HTTPS-only. Use `true` or `false`.

### "Unhealthy" and restarted, with nothing in the panel's log

The image checks `/healthz` every 30 s and counts the container unhealthy after 5 misses in a row (about 2.5
minutes). If that happens while the panel's own log shows no error, the host was most likely overloaded:
look at `sudo journalctl -u docker` around that time for messages like "failed to exit within 10s of kill",
and at swap use (`free -h`). Video transcoding on a Raspberry Pi is a common cause.

## Signed in, but Fail2ban can't be reached

| Message | Fix |
|---|---|
| `The Docker socket proxy refused the request` | The proxy's allow rules must name the Fail2ban container exactly as `FAIL2BAN_CONTAINER` does. In compose, keep each `-allow…` rule in **double quotes**: unquoted, `\\.` stays a double backslash and every request is refused. |
| `Can't reach the Docker socket proxy at …` | The proxy isn't running, isn't on the same network, or its `-allowfrom` doesn't include the panel's container name. |
| `There's no container named '…'` | Set `FAIL2BAN_CONTAINER` to the name `docker ps` shows (and use the same name in the proxy rules). |
| "Fail2ban is restarting (… s so far)" | Normal after a restart; the page refreshes by itself. Restarts can take a while when actions unban and re-ban every address (Cloudflare, for example); **Reload** is quicker for configuration changes. |
