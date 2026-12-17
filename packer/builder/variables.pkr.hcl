variable "family" {
  type = string
}

variable "base_image" {
  type = string
}

variable "builder_version" {
  type = string
}

variable "family_dir" {
  type    = string
  default = ""
}

variable "features" {
  type    = map(string)
  default = {}
}

variable "builder_extensions" {
  type    = list(string)
  default = []
}
