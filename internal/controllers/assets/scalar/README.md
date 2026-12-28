# Vendored Scalar API Reference

- Package: [`@scalar/api-reference`](https://www.npmjs.com/package/@scalar/api-reference) 1.89.0
- File: `dist/browser/standalone.js` of the npm tarball, unmodified
- Source: <https://github.com/scalar/scalar> (`packages/api-reference`)
- Tarball integrity: `sha512-XhE2ze3fQqcJpnBb9BHLjePo5B8lqVRuFuS9Z6/bKBOK4toMwD8ifqPw+yfIK8P5htlOoG23rBTPYNl5SHL3rA==`
- `standalone.js` SHA-256: `022dce79c4b43771ac3cc1e2e258c6c6267eab683aaa00369e9a358aa7ba1ecd`
- License: MIT (`LICENSE`); bundled third-party code in `THIRD_PARTY_NOTICES`

`index.html`, `docs.js` and `docs.css` are ours.

## Upgrade

1. In an empty temporary directory, `npm pack @scalar/api-reference@<version>`
   (it downloads without running package scripts) and check that
   `npm view @scalar/api-reference@<version> dist.integrity` matches
   `echo "sha512-$(openssl dgst -sha512 -binary <tarball> | base64)"`.
2. Copy `package/dist/browser/standalone.js`, `package/LICENSE` and
   `package/THIRD_PARTY_NOTICES` here and update the values above.
3. Check the settings in `docs.js` against the new configuration options,
   including new ones that are enabled by default.
4. Open `/swagger/` as an admin with the browser console and network tab open:
   no requests to other origins, no CSP violations, a request sent from the
   reference succeeds, and both Logout paths return to the login page.
