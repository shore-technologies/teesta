variable "target" {
  type = string
}

variable "pipeline" {
  type    = string
  default = ""
}

variable "target_dir" {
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

# A build of the target cannot do without a payload. The driver stops before
# any work when none is given.
variable "payload_required" {
  type    = bool
  default = false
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

# Comma-separated names of the profiles that the target offers.
variable "profiles" {
  type    = string
  default = ""

  validation {
    condition     = can(regex("^([A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*)?$", var.profiles))
    error_message = "The profiles value must be a comma-separated list of profile names."
  }
}

# Which profiles a build makes when none is selected: all of them, none unless
# some are selected (any), or exactly one that must be selected (one).
variable "profile_selection" {
  type    = string
  default = "all"

  validation {
    condition     = contains(["all", "any", "one"], var.profile_selection)
    error_message = "The profile_selection value must be all, any or one."
  }
}

variable "builder_image" {
  type    = string
  default = ""
}

# What the record of the build states about the image that the build ran in:
# its reference and its digest, and the same for the image that the builder
# scripts of add-on extensions were run on top of. The driver of the build
# passes them; without them the record names no builder image.
variable "builder_image_ref" {
  type    = string
  default = ""
}

variable "builder_image_digest" {
  type    = string
  default = ""
}

variable "builder_base_ref" {
  type    = string
  default = ""
}

variable "builder_base_digest" {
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
