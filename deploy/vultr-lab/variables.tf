variable "region" {
  description = "Vultr region id for the lab VM."
  type        = string
  default     = "fra"
}

variable "plan" {
  description = "Vultr plan id (vc2-1c-1gb is 1 vCPU, 1 GB RAM, 25 GB disk, about 5 USD per month)."
  type        = string
  default     = "vc2-1c-1gb"
}

variable "os_id" {
  description = "Vultr OS id (2284 is Ubuntu 24.04 LTS x64)."
  type        = number
  default     = 2284
}

variable "ssh_key_name" {
  description = "Name of an SSH key that already exists in the Vultr account."
  type        = string
  default     = "ssh-key"
}

variable "admin_cidr" {
  description = "IPv4 CIDR allowed to reach SSH (22) and serafd (8443); use the operator's own IP as a /32."
  type        = string

  validation {
    condition = (
      can(cidrhost(var.admin_cidr, 0))
      && can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+/32$", var.admin_cidr))
    )
    error_message = "admin_cidr must be a single IPv4 address as a /32, such as 203.0.113.7/32."
  }
}

variable "label" {
  description = "Label and hostname of the lab instance."
  type        = string
  default     = "seraf-lab-1"
}
