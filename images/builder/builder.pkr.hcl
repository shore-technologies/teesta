packer {
  # required_plugins and `packer init` exist from Packer 1.7 on.
  required_version = ">= 1.7.0, < 2.0.0"

  required_plugins {
    docker = {
      source  = "github.com/hashicorp/docker"
      version = "= 1.1.5"
    }
  }
}

locals {
  target_dir = var.target_dir == "" ? abspath("${path.root}/../../extensions/${var.target}") : abspath(var.target_dir)
}

source "docker" "builder" {
  image    = var.base_image
  platform = "linux/amd64"
  commit   = true
  # A layer is made from a builder image that the Docker daemon has.
  pull = !var.layer
}

build {
  name    = "tee-builder-${var.target}"
  sources = ["source.docker.builder"]

  provisioner "shell" {
    # The image of a target is made by its builder.sh. A layer runs only the
    # builder scripts of add-on extensions, on top of such an image.
    scripts          = concat(var.layer ? [] : ["${local.target_dir}/builder.sh"], var.builder_extensions)
    environment_vars = [for name, value in var.features : "${upper(name)}=${value}"]
  }

  post-processor "docker-tag" {
    repository = "tee-builder-${var.target}"
    tags       = var.image_tag == "" ? [var.builder_version, "latest"] : [var.image_tag]
  }
}
