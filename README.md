# sysdump

A minimal probe for cloud runtimes. Deploy it to a platform, open the page, and see what your code really gets: request headers, environment variables, OS, CPU, memory, disk, network, and process data.

Values are not redacted, so the page is always behind a password.

It is one file, `server.ts`, with no runtime dependencies. Node.js 24 runs the TypeScript source directly.

Run it with Node.js 24 or later:

```sh
node server.ts
```

Or run it with Docker:

```sh
docker build -t sysdump .
docker run -p 3000:3000 sysdump
```

Then open http://localhost:3000 and sign in.

## Set the password

Set the password with the `SYSDUMP_PASSWORD` environment variable or with the `--password` flag. The flag wins. The password must have 12 characters or more.

```sh
SYSDUMP_PASSWORD="$(openssl rand -base64 24)" node server.ts
docker run -p 3000:3000 -e SYSDUMP_PASSWORD sysdump
```

Use the environment variable where you can, because `ps` shows the flag to other users of the host.

If you set no password, the server makes a random password of 192 bits at each start and prints it one time to stderr:

```
No password is set, so sysdump made this password:

  <password>

Each start and each instance makes a different password. Set SYSDUMP_PASSWORD on a platform that keeps logs or runs more than one instance.
```

## How the protection works

- Each route and each method needs a session. A client with no session gets status 401 and the sign-in page
- The session cookie is valid for 1 hour. A new password stops all sessions
- The page shows `[redacted]` in place of the password and the session cookie
- One process accepts 10 sign-in attempts in each minute from all clients, then answers with status 429
- The server refuses plain HTTP with status 403, because plain HTTP sends the password as clear text. `localhost` is the exception. A proxy that ends TLS must send `x-forwarded-proto: https`. On a network that you trust, set `SYSDUMP_ALLOW_HTTP=1` to permit plain HTTP

## Limits

- On a platform that runs more than one instance, set `SYSDUMP_PASSWORD`. Without it, each instance makes a different password, and the platform keeps each password in its logs
- The attempt limit is in the memory of one process. With 5 instances, a client gets 50 attempts in each minute. Use a long random password
- A health check with no session gets status 401
- Where the platform has its own access control, such as Vercel Deployment Protection, turn it on also
- Remove the deployment when the work is done
