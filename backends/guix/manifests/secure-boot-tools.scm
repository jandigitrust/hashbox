;; Tool closure for deriving the non-promotable Secure Boot capability image.
;; Package resolution is pinned by backends/guix/channels.scm and must run
;; through the authenticated Guix launcher. Signing happens on the operator's
;; host; the private key is not an input to the builder's Guix environment.
(use-modules (guix profiles))
(load (string-append (dirname (current-filename)) "/uki-tools.scm"))

(concatenate-manifests
 (list (packages->manifest (list hashbox-uki-tools))
 (specifications->manifest
 '("bash-minimal"
   "coreutils"
   "diffutils"
   "e2fsprogs"
   "libfaketime"
   "mtools"
   "openssl"
   "python-wrapper"
   "python-pefile"
   "sbsigntools"))))
