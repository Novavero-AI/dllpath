# Security policy

Do not open a public issue for a vulnerability. Report it privately through
[GitHub's vulnerability reporting](https://github.com/Novavero-AI/dllpath/security/advisories/new).

dllpath reads and rewrites files it did not build, so a crafted PE file that
makes it read or write outside the file, or write a path other than the one
requested, is in scope. Include the file or the smallest input that shows it,
the command you ran and `dllpath --version`.
