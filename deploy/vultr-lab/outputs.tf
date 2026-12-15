output "ipv4" {
  description = "Public IPv4 address of the lab VM."
  value       = vultr_instance.lab.main_ip
}

output "ssh" {
  description = "SSH command for the lab VM."
  value       = "ssh seraf@${vultr_instance.lab.main_ip}"
}
