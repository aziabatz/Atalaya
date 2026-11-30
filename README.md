# Atalaya

> [!WARNING]
> This README file was generated using an LLM, and may contain inaccuracies.


Atalaya helps you keep track of the software installed on your Linux servers and
flags versions affected by known vulnerabilities.

Atalaya is an agentless service. This means you don't need to
install any software nor service in the servers. Instead, it uses
a simple SSH connections and a pair of query commands.

Atayalaya compares installed packages with OSV vulnerability reports and highlights
issues listed in the CISA Vulnerabilities catalog.
For advisories with a CVE, it adds an EPSS estimate of the chance of exploitation in the next
30 days.

Atalaya also reads Docker Compose files you choose and lists their services and
image references. However, it does not inspect the software inside container images.

## Getting started

### Docker

You need Docker on the machine running Atalaya and SSH access to the Linux
servers you want to inventory. One container includes everything: the web app,
the API, the worker and MongoDB.

```sh
docker run -d --name atalaya --restart unless-stopped \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8000:8000 -v atalaya:/data \
  ghcr.io/aziabatz/atalaya:edge
docker exec -it atalaya python -m app.set_password
```

The second command sets the login password. Nobody can log in until you set it.
Run it again to change the password and close all sessions. The options on the
second line of `docker run` isolate the container. Atalaya also works without them.

Open [http://localhost:8000](http://localhost:8000).

To open it from other computers on an internal network, use the server's internal
IP address instead of `127.0.0.1`, as in `-p 10.0.0.5:8000:8000`. Then open
`http://10.0.0.5:8000`.

> [!IMPORTANT]
> HTTP is not encrypted: anyone who can see the traffic can steal the password,
> the session and any credentials you enter. Use it only on a network you trust or
> over a VPN, never from the internet. Limit who can reach the port with your
> network's firewall, because Docker can bypass `ufw`. Otherwise, use an HTTPS
> reverse proxy that keeps the `Host` header, or an SSH tunnel.

The `atalaya` volume keeps the database and the SSH key. Back it up before
updating, with the container stopped. To update, download the new image and
replace the container. **Do not delete the volume:**

```sh
docker pull ghcr.io/aziabatz/atalaya:edge
docker stop atalaya
docker rm atalaya
```

Then repeat the `docker run` command. The password is kept. After the first
version is published, you can replace `edge` with its number, such as `0.1.0`.

If the image is private, first run `docker login ghcr.io` with a token that can
only read images. To use GitLab, replace the image with the path shown in the
project's container registry.

### Docker Compose

`compose.yml` runs the same container with the same isolation, in its own volume.
To build the image from the source code:

```sh
docker compose up --build -d
docker compose exec atalaya python -m app.set_password
```

To use a published image, you only need `compose.yml` and a `.env` file with
`ATALAYA_IMAGE=ghcr.io/aziabatz/atalaya` and `ATALAYA_VERSION=edge`. To install
or update:

```sh
docker compose pull
docker compose up -d --no-build
```

### Publish an image

GitHub Actions publishes to GitHub's registry (GHCR) and GitLab CI to the
project's GitLab registry. Both run the linter and API tests first, and publish
nothing if they or the build fail:

- A push to `main` publishes `edge`.
- A version tag such as `v0.1.0` publishes `0.1.0` and `latest`.

Push to each service where you want to publish the image:

```sh
git tag v0.1.0
git push origin main v0.1.0
git push gitlab main v0.1.0
```

This assumes `gitlab` is a Git remote for your GitLab project. It needs the
container registry enabled and a runner that can run privileged containers
(Docker-in-Docker). Images are built for `amd64` only. Check their visibility in
each registry.

The image includes MongoDB Community Server, licensed under the
[SSPL](https://www.mongodb.com/licensing/server-side-public-license). Review its
terms before sharing the image.

## Add a server

Open **Targets** in the web app, choose **Add host**, and enter the server's name,
address, and SSH port. Select **Next** and choose how Atalaya will log in.

- **Create the atalaya user (recommended)** — Copy the command from the wizard
  and run it on the server with an account that has `sudo` access. The command
  creates the `atalaya` account and installs its SSH key. Paste the output back
  into the wizard so it can check the server's fingerprint.
- **Use an existing account** — Verify the server's fingerprint and enter the
  username. If the account already trusts Atalaya's key, select **Atalaya's key
  is already authorized**. Otherwise, enter the account's password or a private
  key without a passphrase. Atalaya uses it once to authorize its own key.

Choose **Connect and add**. Atalaya tests the connection, saves the server, and
starts the first scan.

Package inventory is collected on Debian, Ubuntu, Red Hat, Rocky Linux,
AlmaLinux, Alpine, SUSE, and openSUSE hosts. Vulnerability data is downloaded
automatically, and only for the systems of the hosts you add.

The background worker runs daily scans and refreshes vulnerability data on a
schedule. You can change the scan schedule and configure email or webhook alerts
in **Settings**.

## Development

Development uses the same image as production. `compose.dev.yml` adds live
reload to `compose.yml` and keeps its data in a separate volume. You can also use `make dev`.

Start the web app and API with live reload at
[http://localhost:4200](http://localhost:4200):

```sh
docker compose -f compose.yml -f compose.dev.yml up --build
```

Development has the same login. Set its password once:

```sh
docker compose -f compose.yml -f compose.dev.yml exec atalaya python -m app.set_password
```

Stop the development services with `make dev-down`.
Manual scans are available in **Targets**. The worker is off because
it scans the real hosts. To start it, run `RUN_WORKER=true make dev`. It has no
live reload; restart the container after code changes.
Run the command with `--build` after changing API dependencies.
Run `make check` for linting, API tests, and a web build.

See [docs/architecture.md](docs/architecture.md) for implementation details.

## License

[BSD 3-Clause](LICENSE).

> If you fork it, let us know. We might switch!
