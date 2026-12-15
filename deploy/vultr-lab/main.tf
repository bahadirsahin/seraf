# Existing key in the account; looked up by name, never created or modified here.
data "vultr_ssh_key" "operator" {
  filter {
    name   = "name"
    values = [var.ssh_key_name]
  }
}

resource "vultr_firewall_group" "lab" {
  description = "seraf-lab"
}

resource "vultr_firewall_rule" "ssh" {
  firewall_group_id = vultr_firewall_group.lab.id
  protocol          = "tcp"
  ip_type           = "v4"
  subnet            = split("/", var.admin_cidr)[0]
  subnet_size       = tonumber(split("/", var.admin_cidr)[1])
  port              = "22"
  notes             = "ssh from admin"
}

resource "vultr_firewall_rule" "serafd" {
  firewall_group_id = vultr_firewall_group.lab.id
  protocol          = "tcp"
  ip_type           = "v4"
  subnet            = split("/", var.admin_cidr)[0]
  subnet_size       = tonumber(split("/", var.admin_cidr)[1])
  port              = "8443"
  notes             = "serafd from admin (widen to runner IPs later)"
}

resource "vultr_instance" "lab" {
  # Create the rules first: rules added while the instance was being created were
  # not applied to it until a later rule change (seen on Vultr, 2026-12-16).
  depends_on = [vultr_firewall_rule.ssh, vultr_firewall_rule.serafd]

  label             = var.label
  hostname          = var.label
  region            = var.region
  plan              = var.plan
  os_id             = var.os_id
  tags              = ["seraf-lab"]
  firewall_group_id = vultr_firewall_group.lab.id
  ssh_key_ids       = [data.vultr_ssh_key.operator.id]
  enable_ipv6       = false
  backups           = "disabled"
  ddos_protection   = false
  activation_email  = false
  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    ssh_public_key = trimspace(data.vultr_ssh_key.operator.ssh_key)
  })
}
