packer {
  required_plugins {
    docker = {
      source  = "github.com/hashicorp/docker"
      version = "= 1.1.5"
    }
  }
}

locals {
  family_dir = var.family_dir == "" ? abspath("${path.root}/../../extensions/${var.family}") : abspath(var.family_dir)
}

source "docker" "builder" {
  image    = var.base_image
  platform = "linux/amd64"
  commit   = true
}

build {
  name    = "tee-builder-${var.family}"
  sources = ["source.docker.builder"]

  provisioner "shell" {
    scripts          = concat(["${local.family_dir}/builder.sh"], var.builder_extensions)
    environment_vars = [for name, value in var.features : "${upper(name)}=${value}"]
  }

  post-processor "docker-tag" {
    repository = "tee-builder-${var.family}"
    tags       = [var.builder_version, "latest"]
  }
}
