# Logbell in Docker, also on a Raspberry Pi

[← README](../README.md)

For Linux on amd64 (PC, server) and arm64 (Raspberry Pi 4 and 5 with a 64-bit system). No image is published: you build it from these sources. The image holds one program and the certificate authorities, about 30 MB, and nothing else, not even a shell.

Docker is not needed to run Logbell on a Raspberry Pi. The `linux-arm64` program from the releases does the same without it; see the [quickstart](quickstart.md).

## Start

You need Docker with the compose plugin, these sources, and a directory on a disk that can take the logs.

```bash
sudo mkdir -p /mnt/ssd/logbell                        # on an SSD, see below
echo LOGBELL_DIR=/mnt/ssd/logbell > .env              # next to compose.yaml
docker compose up -d --build
docker compose logs | grep 'temporary password'       # shown once
```

Open `https://<address of this machine>:8080` and go on with step 2 of the [quickstart](quickstart.md). Everything else is set up in the console.

**Building for a Raspberry Pi on a PC** is much faster than on the Pi itself. The PC only compiles, so it needs no emulation:

```bash
docker build --platform linux/arm64 -t logbell .
docker save logbell | ssh pi@raspberrypi docker load
```

Then copy `compose.yaml` and `.env` to the Pi and run `docker compose up -d` there, without `--build`.

## Why the network of the host

Logbell tells devices apart by the address their logs come from. In Docker's own network, a published port can hand the logs on with the address of Docker's gateway, such as 172.17.0.1, in place of the switch's. Every device would then be the same one: one name, one archive directory, alerts mixed up. `network_mode: host` leaves out that step, and the address stays that of the device.

What follows from it:

- Ports 514 (UDP and TCP), 6514 and 8080 are those of the machine, and `ports:` has no effect. If its rsyslog receives remote logs already, port 514 is in use; Logbell says so and starts anyway. Choose another port under "System → Receive", or stop rsyslog from receiving.
- The firewall of the machine applies. Allow 514 and 6514 only from your devices and 8080 only from where you administer.
- It takes a Linux machine. Docker Desktop on Windows or macOS runs containers in a virtual machine of its own; use the Logbell program for those systems instead.

## Logs belong on an SSD

Every line is written twice, to the archive and to the search database. About 10 lines a second make about 1 GB a day. An SD card wears out under that and is slow at it; use an SSD on USB or NVMe and point `LOGBELL_DIR` to it.

- The container does not start when the directory is missing. If the SSD was not mounted after a reboot, that is what you see, instead of an empty Logbell that fills the SD card.
- Mount the disk through `/etc/fstab`, so that it is there before Docker starts.
- Use a file system of Linux, such as ext4. exFAT and NTFS do not keep the access rights that protect the passwords.
- The database keeps 90 days, at that rate about 100 GB. On a small disk keep fewer, with `command: ["-retention", "30"]` in `compose.yaml`. The archive is compressed after a day and is deleted only when less than 5% of the disk is free.

## Also good to know

- **Clock**: the container uses the clock and time zone of the machine (`/etc/localtime`). Maintenance windows and the duty roster go by it. A Raspberry Pi before model 5 has no battery-backed clock, so give it a time server.
- **Bursts of logs**: allow a larger receive buffer on the machine; a container cannot do it: `echo net.core.rmem_max=16777216 | sudo tee /etc/sysctl.d/90-logbell.conf && sudo sysctl --system`.
- **Email**: the container has no local mail program. Use the direct SMTP channel.
- **Log files that rsyslog writes already**: mount their directory, for example `- /var/log/remote:/var/log/remote:ro` under `volumes:`, and enter it under "System → Receive".
- **Upgrade**: make a backup in the console, get the new sources, and run `docker compose up -d --build` again. The data directory stays as it is, and it is the same one the program uses without Docker, so you can change from one to the other. Do not run both on it at the same time.
- **Version**: `LOGBELL_VERSION=v3.12.2 docker compose build` gives the image the version that the console shows. Without it the console says "docker".

## Not yet verified

The arm64 image was built, but it has not run on a real Raspberry Pi.
