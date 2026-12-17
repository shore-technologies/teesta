variable "target" {
  type = string
}

variable "family" {
  type = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]+$", var.family))
    error_message = "The family must contain only letters, numbers, underscores or hyphens."
  }
}

variable "family_dir" {
  type    = string
  default = ""
}

variable "payload_kind" {
  type = string

  validation {
    condition     = contains(["dir", "image", "binary"], var.payload_kind)
    error_message = "The payload_kind must be dir, image or binary."
  }
}

variable "payload_source" {
  type = string
}

variable "payload_ref" {
  type    = string
  default = ""
}

# The release asset of the teesta guest tool that the target packages into
# its images; it names the guest architecture. The driver passes the binary
# in guest_tool_path.
variable "guest_tool" {
  type    = string
  default = ""

  validation {
    condition     = contains(["", "teesta-linux-amd64", "teesta-linux-arm64"], var.guest_tool)
    error_message = "The guest_tool value must be teesta-linux-amd64 or teesta-linux-arm64."
  }
}

variable "guest_tool_path" {
  type    = string
  default = ""
}

variable "artifacts" {
  type = list(string)
}

variable "measurements" {
  type = list(string)
}

variable "settings" {
  type    = map(string)
  default = {}
}

variable "settings_override" {
  type    = map(string)
  default = {}
}

variable "mounts" {
  type    = map(string)
  default = {}
}

variable "builder_image" {
  type    = string
  default = ""
}

variable "cache_volume" {
  type    = string
  default = ""
}

variable "cache_path" {
  type    = string
  default = ""
}

variable "docker_socket" {
  type    = bool
  default = false
}

variable "privileged" {
  type    = bool
  default = false
}

variable "devices" {
  type    = list(string)
  default = []
}

variable "extensions" {
  type    = map(string)
  default = {}
}

variable "output_dir" {
  type    = string
  default = "output"
}

variable "output_uid" {
  type    = string
  default = "1000"
}

variable "output_gid" {
  type    = string
  default = "1000"
}
