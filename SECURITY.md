# Security policy

## Supported versions

Only the latest release gets security fixes.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Older releases | No |

## Report a vulnerability

Do not report a vulnerability in a public issue.

1. Go to [Report a vulnerability](https://github.com/makan1869/security-scanner/security/advisories/new).
2. Describe the problem and the version that you use.
3. Give the steps or a small code sample that shows the problem.
4. Tell the possible effect, for example code execution in the build or a leak of secrets.

The report stays private until a fix is available. The maintainer replies as soon as possible.

## What to report here

Report problems in security-scanner itself here. For example:

- A rule or the plugin executes code from the scanned project.
- The plugin sends data from the scanned project to a remote system.
- A release artifact is not signed or does not agree with the source code.

A rule that does not find an issue (false negative), or that finds an issue that is not
there (false positive), is not a vulnerability. Report it in a public
[issue](https://github.com/makan1869/security-scanner/issues).
