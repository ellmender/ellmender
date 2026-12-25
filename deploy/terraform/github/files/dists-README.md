# dists

This repository builds the packages that the [ellmender](https://github.com/ellmender/ellmender)
publishes to PyPI and npm. Each package is built from the repository of the same name in this
organization: the PyPI project `ellmender-<repository>`, the npm package
`@ellmender/<repository>`.

* A job asks the supervisor to build a repository at a commit. The supervisor sends a
  `repository_dispatch` event here, and a workflow builds that commit:
  [dists.yml](.github/workflows/dists.yml) for Python (runs titled `dists <repository>@<commit>`),
  [npm.yml](.github/workflows/npm.yml) for npm (runs titled `npm <repository>@<commit>`).
* On a second request, the supervisor publishes the files of a successful run. Before that, it
  checks that they belong to that repository's package and that all files have one version. The
  outcome is recorded in the job's audit log.

The workflows are managed by Terraform. Jobs cannot change them, and they hold no secrets: the
PyPI and npm tokens stay with the supervisor.
