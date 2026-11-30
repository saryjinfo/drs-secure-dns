# Contributing

Contributions to testing, documentation, security
and Linux compatibility are welcome.

Create a dedicated feature or fix branch.

Run the regression suite before submitting changes:

    python3 -B -m unittest discover -s tests -v

Do not weaken security checks or introduce
unrestricted recursive DNS access.

Never include credentials, private keys or
personal deployment information.

Contributions are subject to Apache License 2.0.
