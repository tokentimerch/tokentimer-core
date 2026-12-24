#!/bin/bash
# Boots an official cloud image with KVM on a disposable GitHub-hosted runner.
#   vm.sh start <almalinux-9|ubuntu-26.04>   create and boot the machine
#   vm.sh run                                run the script on stdin as root
#   vm.sh reset                              cut the power and boot again
set -euo pipefail
DIR=${VM_DIR:?}
SSH_OPTIONS="-i $DIR/key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"

if [ "$1" = reset ]; then
  { echo system_reset; sleep 1; } | sudo socat - "UNIX-CONNECT:$DIR/monitor"
  exit
fi

if [ "$1" = run ]; then
  exec ssh $SSH_OPTIONS lab@127.0.0.1 'cat > /tmp/run.sh && sudo env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin bash /tmp/run.sh'
fi

case "$2" in
  almalinux-9)
    url=https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-9.9-20261130.x86_64.qcow2
    sha=8d1aefbea25472d141055c2aa0a9da383fae2a948d676de8a689b47f74c1ee5b ;;
  ubuntu-26.04)
    url=https://cloud-images.ubuntu.com/releases/26.04/release/ubuntu-26.04-server-cloudimg-amd64.img
    sha=3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0 ;;
  *) echo "unknown image: $2" >&2; exit 1 ;;
esac

sudo apt-get update -q >/dev/null
sudo apt-get install -yq qemu-system-x86 qemu-utils cloud-image-utils socat >/dev/null
mkdir -p "$DIR"
curl -fsSL --retry 3 -o "$DIR/disk.qcow2" "$url"
echo "$sha  $DIR/disk.qcow2" | sha256sum --check
qemu-img resize -q "$DIR/disk.qcow2" 40G
ssh-keygen -q -t ed25519 -N '' -f "$DIR/key"
cat > "$DIR/user-data" <<CLOUD
#cloud-config
hostname: http01-lab
users:
  - name: lab
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ["$(cat "$DIR/key.pub")"]
CLOUD
cloud-localds "$DIR/seed.iso" "$DIR/user-data"
# Port 80 of the runner reaches the web server of the machine, as on a public host.
sudo qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 9216 \
  -drive "file=$DIR/disk.qcow2,if=virtio" -drive "file=$DIR/seed.iso,if=virtio,format=raw" \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:80-:80 \
  -display none -serial "file:$DIR/console.log" -monitor "unix:$DIR/monitor,server,nowait" -daemonize
for _ in $(seq 60); do
  if ssh $SSH_OPTIONS lab@127.0.0.1 true 2>/dev/null; then
    ssh $SSH_OPTIONS lab@127.0.0.1 'sudo cloud-init status --wait >/dev/null || true; . /etc/os-release; echo "$PRETTY_NAME, $(uname -r), $(systemctl --version | head -1), SELinux $(getenforce 2>/dev/null || echo absent)"'
    exit
  fi
  sleep 5
done
tail -50 "$DIR/console.log"; exit 1
