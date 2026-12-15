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

locals {
  gateway = "192.168.50.1"
  vms = {
    siem = {
      ip      = "192.168.50.10"
      memory  = 4096
      vcpu    = 2
      disk_gb = 30
    }
    target = {
      ip      = "192.168.50.20"
      memory  = 4096
      vcpu    = 2
      disk_gb = 30
    }
  }
  ssh_pubkey = trimspace(file(pathexpand(var.ssh_public_key_path)))
}

resource "libvirt_pool" "lab" {
  name = "lab"
  type = "dir"
  path = pathexpand("~/lab-pool")
}

resource "libvirt_network" "lab" {
  name      = "lab-net"
  mode      = "nat"
  addresses = ["192.168.50.0/24"]
  dhcp {
    enabled = true
  }
  dns {
    enabled = true
  }
}

resource "libvirt_volume" "base" {
  name   = "ubuntu-base.qcow2"
  pool   = libvirt_pool.lab.name
  source = var.base_image
  format = "qcow2"
}

resource "libvirt_volume" "vm" {
  for_each       = local.vms
  name           = "${each.key}.qcow2"
  pool           = libvirt_pool.lab.name
  base_volume_id = libvirt_volume.base.id
  size           = each.value.disk_gb * 1024 * 1024 * 1024
}

resource "libvirt_cloudinit_disk" "vm" {
  for_each = local.vms
  name     = "${each.key}-init.iso"
  pool     = libvirt_pool.lab.name

  user_data = templatefile("${path.module}/cloud-init/${each.key}.yaml", {
    hostname   = each.key
    ssh_pubkey = local.ssh_pubkey
  })

  network_config = templatefile("${path.module}/cloud-init/network.yaml", {
    ip      = each.value.ip
    gateway = local.gateway
  })
}

resource "libvirt_domain" "vm" {
  for_each  = local.vms
  name      = "lab-${each.key}"
  memory    = each.value.memory
  vcpu      = each.value.vcpu
  cloudinit = libvirt_cloudinit_disk.vm[each.key].id

  # CPU de l'hote : le CPU virtuel par defaut (qemu64) est refuse par les
  # images recentes (glibc exige x86-64-v2).
  cpu {
    mode = "host-passthrough"
  }

  network_interface {
    network_id     = libvirt_network.lab.id
    wait_for_lease = false
  }

  disk {
    volume_id = libvirt_volume.vm[each.key].id
  }

  console {
    type        = "pty"
    target_port = "0"
    target_type = "serial"
  }
}

output "vm_ips" {
  value = { for name, vm in local.vms : name => vm.ip }
}
