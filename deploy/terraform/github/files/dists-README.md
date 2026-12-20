# dists

This repository builds the Python distributions (sdist and wheels) that the
[ellmender](https://github.com/ellmender/ellmender) publishes to PyPI. Every PyPI project of
the ellmender is named `ellmender-<repository>` and is built from the repository of that name in
this organization.

* A job asks the supervisor to build a repository at a commit. The supervisor sends a
  `repository_dispatch` event here, and [the workflow](.github/workflows/dists.yml) builds that
  commit. Each run is titled `dists <repository>@<commit>`.
* On a second request, the supervisor uploads the files of a successful run to PyPI. Before
  uploading, it checks that every file belongs to that repository's project and that all files
  have one version. The outcome is recorded in the job's audit log.

The workflow is managed by Terraform. Jobs cannot change it, and it holds no secrets: the PyPI
token stays with the supervisor.
