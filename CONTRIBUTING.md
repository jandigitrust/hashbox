# Contributing

HashBox Preview is a checkout-based Python CLI. Keep a change focused on
the operator path it affects, and update the corresponding task guide when
behavior changes. The [documentation index](docs/README.md) names the
authoritative guide for each task.

## Local development

Use Python 3.11 or newer. From the checkout:

```sh
./bin/setup-venv
. .venv/bin/activate
hashbox --help
PYTHONPATH=src python -m unittest discover -s tests -v
```

`setup-venv` creates an ignored local environment without downloading
packages. The unit tests do not require Azure resources. Run
`make check-measurements` when changing export behavior. For a user
installation and a shell-wide `hashbox` command, follow the
[pipx procedure](docs/operator-guide.md#install-the-cli).

The image build, live Azure run, guest checks and reference publication
exercise separate boundaries. Report exactly which checks ran and the source
revision used; a local test pass does not establish a fresh CVM boot.
Use the [operator guide](docs/operator-guide.md) for live-run prerequisites,
cost and cleanup before initiating cloud effects.

## Source and pull requests

Keep credentials, private keys, unredacted logs, run records and build
artifacts outside tracked source. `.local/`, `dist/` and the tool
caches are ignored, but inspect staged files before committing. The
[security boundary](SECURITY.md) explains why the source archive needs an
operator check before upload.

Document new options with defaults, effects and recovery behavior. Keep
historical results in dated, revision-specific records. In a PR, summarize
the behavior, any migration or cost effect, and the checks actually run.
Review the complete diff against its base before publication.
