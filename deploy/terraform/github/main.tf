# The ellmender GitHub organization's repositories, managed as the GitHub App itself.
#
#   terraform init && terraform apply    # key from ~/.config/ellmender/github-app.pem, or -var app_key_file=…
#
# The App's own settings (permissions, events, webhook) cannot be changed through the API;
# github-app.json in this directory records them, and creates the App with GitHub's manifest
# flow when setting up a new organization (see README.md).

terraform {
  required_version = ">= 1.6"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.6"
    }
  }
  backend "gcs" {
    bucket = "terraform-state-ellmender"
    prefix = "github"
  }
}

variable "org" {
  type    = string
  default = "ellmender"
}

variable "app_id" {
  type    = string
  default = "6090608"
}

variable "installation_id" {
  type    = string
  default = "195292868"
}

variable "app_key_file" {
  description = "Path of the App's private key (PEM); default ~/.config/ellmender/github-app.pem"
  type        = string
  default     = null
}

provider "github" {
  owner = var.org
  app_auth {
    id              = var.app_id
    installation_id = var.installation_id
    pem_file        = file(coalesce(var.app_key_file, pathexpand("~/.config/ellmender/github-app.pem")))
  }
}

locals {
  # Names must match audit_repo, transcripts_repo and legal_repo in the supervisor's config.toml.
  repos = {
    audit = {
      description     = "Public audit log of ellmender jobs, grants and takedowns (written by the supervisor)"
      has_discussions = false
    }
    transcripts = {
      description     = "Full transcripts of ellmender jobs (written by the jobs' proxy VMs)"
      has_discussions = false
    }
    legal = {
      description     = "Takedown and legal requests for the ellmender organization"
      has_discussions = false
    }
    proposals = {
      description     = "Propose work for ellmender agents"
      has_discussions = true
    }
  }
}

resource "github_repository" "reserved" {
  for_each = local.repos

  name            = each.key
  description     = each.value.description
  visibility      = "public"
  has_issues      = true
  has_discussions = each.value.has_discussions
  has_projects    = false
  has_wiki        = false
  auto_init       = true
  # The audit log and takedown records are evidence: never delete them with Terraform.
  archive_on_destroy = true

  lifecycle {
    ignore_changes = [auto_init]
  }
}

# The logs are append-only: every job's proxy VM can commit to `transcripts`, but while this rule
# is active nobody, including the App, can rewrite the history of either repository.
resource "github_repository_ruleset" "append_only" {
  for_each    = toset(["audit", "transcripts"])
  name        = "append-only"
  repository  = github_repository.reserved[each.key].name
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH"]
      exclude = []
    }
  }

  rules {
    deletion         = true
    non_fast_forward = true
  }
}

# ellmender's own source. Its releases are the worker binary that every worker VM downloads at
# boot, so the supervisor reserves it (source_repo): jobs never get write access.
resource "github_repository" "source" {
  name               = "ellmender"
  description        = "An autonomous AI maintainer of free software, funded by the people who need the work done"
  visibility         = "public"
  has_issues         = true
  has_discussions    = false
  has_projects       = false
  has_wiki           = false
  archive_on_destroy = true

  # Pages (the job viewer) is switched on by hand: the App has no permission for it.
  lifecycle {
    ignore_changes = [pages]
  }
}

resource "github_repository_file" "takedown_template" {
  repository          = github_repository.reserved["legal"].name
  file                = ".github/ISSUE_TEMPLATE/takedown.md"
  content             = file("${path.module}/files/takedown.md")
  commit_message      = "Update the takedown request template"
  overwrite_on_create = true
}

# These repositories were first created by hand (2026-12-20).
locals {
  created_by_hand = toset(["audit", "legal", "proposals"])
}

import {
  for_each = local.created_by_hand
  to       = github_repository.reserved[each.key]
  id       = each.key
}

import {
  to = github_repository_file.takedown_template
  id = "legal:.github/ISSUE_TEMPLATE/takedown.md:main"
}

resource "github_repository_file" "readme" {
  for_each            = local.repos
  repository          = github_repository.reserved[each.key].name
  file                = "README.md"
  content             = file("${path.module}/files/${each.key}-README.md")
  commit_message      = "Explain what this repository is for"
  overwrite_on_create = true
}

import {
  for_each = local.created_by_hand
  to       = github_repository_file.readme[each.key]
  id       = "${each.key}:README.md:main"
}

# Builds the packages that the supervisor publishes to PyPI and npm (publish_pypi, publish_npm).
# The supervisor reserves it (config dists_repo): jobs never get write access, because its
# workflows decide what is built. Builds run untrusted project code, so they run here and never
# in the source repository, whose releases worker VMs boot.
resource "github_repository" "dists" {
  name               = "dists"
  description        = "Builds the packages that ellmender publishes to PyPI and npm"
  visibility         = "public"
  has_issues         = false
  has_discussions    = false
  has_projects       = false
  has_wiki           = false
  auto_init          = true
  archive_on_destroy = true

  lifecycle {
    ignore_changes = [auto_init]
  }
}

resource "github_repository_file" "dists_readme" {
  repository          = github_repository.dists.name
  file                = "README.md"
  content             = file("${path.module}/files/dists-README.md")
  commit_message      = "Explain what this repository is for"
  overwrite_on_create = true
}

# Committing a workflow needs the App's `workflows` permission (github-app.json).
resource "github_repository_file" "dists_workflow" {
  repository          = github_repository.dists.name
  file                = ".github/workflows/dists.yml"
  content             = file("${path.module}/files/dists.yml")
  commit_message      = "Update the build workflow"
  overwrite_on_create = true
}

resource "github_repository_file" "npm_workflow" {
  repository          = github_repository.dists.name
  file                = ".github/workflows/npm.yml"
  content             = file("${path.module}/files/npm.yml")
  commit_message      = "Update the npm build workflow"
  overwrite_on_create = true
}
