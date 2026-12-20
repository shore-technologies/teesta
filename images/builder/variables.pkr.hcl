variable "target" {
  type = string
}

variable "base_image" {
  type = string
}

variable "builder_version" {
  type = string
}

variable "target_dir" {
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

# true: run only builder_extensions, on top of base_image, which the Docker
# daemon has and which is not pulled.
variable "layer" {
  type    = bool
  default = false
}

# The single tag of the image. Without it the image is tagged with
# builder_version and "latest", as the Makefile workflow expects.
variable "image_tag" {
  type    = string
  default = ""
}
