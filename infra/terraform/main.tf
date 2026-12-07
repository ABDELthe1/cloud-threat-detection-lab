terraform {
  required_providers {
    libvirt = {
      source  = "dmacvicar/libvirt"
      version = "0.7.6"
    }
  }
}

provider "libvirt" {
  uri = "qemu:///system"
}

variable "ssh_public_key_path" {
  type    = string
  default = "~/.ssh/id_ed25519.pub"
}

variable "base_image" {
  type    = string
  default = "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
}

resource "libvirt_pool" "lab" {
  name = "lab"
  type = "dir"
  path = "/var/lib/libvirt/lab-pool"
}

resource "libvirt_network" "lab" {
  name      = "lab-net"
  mode      = "nat"
  addresses = ["192.168.50.0/24"]
  dhcp {
    enabled = true
  }
}

resource "libvirt_volume" "base" {
  name   = "ubuntu-base.qcow2"
  pool   = libvirt_pool.lab.name
  source = var.base_image
  format = "qcow2"
}

resource "libvirt_volume" "test" {
  name           = "test.qcow2"
  pool           = libvirt_pool.lab.name
  base_volume_id = libvirt_volume.base.id
  size           = 21474836480
}

resource "libvirt_cloudinit_disk" "test" {
  name = "test-init.iso"
  pool = libvirt_pool.lab.name
  user_data = templatefile("${path.module}/cloud-init/user-data.yaml", {
    hostname   = "lab-test"
    ssh_pubkey = trimspace(file(pathexpand(var.ssh_public_key_path)))
  })
}

resource "libvirt_domain" "test" {
  name      = "lab-test"
  memory    = 2048
  vcpu      = 2
  cloudinit = libvirt_cloudinit_disk.test.id

  network_interface {
    network_id     = libvirt_network.lab.id
    wait_for_lease = true
  }

  disk {
    volume_id = libvirt_volume.test.id
  }

  console {
    type        = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

output "test_ip" {
  value = libvirt_domain.test.network_interface[0].addresses[0]
}
