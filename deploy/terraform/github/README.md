# GitHub organization

Terraform for the organization's reserved repositories (`audit`, `transcripts`, `legal` with its
takedown issue template, and `proposals` with Discussions). It authenticates as the GitHub App, so it needs
the App's private key, by default at `~/.config/ellmender/github-app.pem`:

```sh
gcloud secrets versions access latest --secret=ellmender-github-app-key --project=ellmender \
  > ~/.config/ellmender/github-app.pem   # (umask 077)
terraform init && terraform apply
```

State is in the same GCS bucket as the supervisor's (prefix `github`). Removing a repository
from the configuration archives it instead of deleting it.

## The App

GitHub offers no API to change an existing App's permissions, events or webhook, so they are
recorded in [`github-app.json`](github-app.json) as an
[App manifest](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest).
For a new organization, register the App from it with the manifest flow, which returns the App ID
and its private key (store the key in Secret Manager as `ellmender-github-app-key`). For the existing
App, keep its settings in step with the manifest by hand, and accept the changed permissions on
the installation afterwards. Install the App on the organization for all repositories, then set
`app_id` and `installation_id` here.
