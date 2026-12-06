// Package releasepair archives a staged release pair, the native aweb
// executable beside its private framework bundle, and installs such an
// archive by exclusive extraction (docs/design/aweb-cli.md section 2.8.1, The
// bundle digest; docs/vectors/framework-bundle-digest-v1.json,
// staging_and_extraction). The archive is a gzip tar, as aw's release
// archives are.
package releasepair
