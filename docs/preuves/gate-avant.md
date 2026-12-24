## Quality gate final : livraison BLOQUÉE

- 238 constat(s) CRITICAL, maximum autorisé : 0
- 2799 constat(s) HIGH, maximum autorisé : 0
- 9165 constat(s) MEDIUM, maximum autorisé : 10

| Critique | Haute | Moyenne | Basse |
|---|---|---|---|
| 238 | 2799 | 9165 | 2595 |

| Sévérité | Outil | Règle | Emplacement | Correctif |
|---|---|---|---|---|
| CRITICAL | gitleaks | aws-access-token | `app/__init__.py:14` |  |
| CRITICAL | gitleaks | cle-secrete-en-dur | `app/__init__.py:15` |  |
| CRITICAL | trivy-deps | CVE-2020-14343 | `pyyaml@5.3.1` | 5.4 |
| CRITICAL | trivy-image | CVE-2025-14087 | `gir1.2-glib-2.0@2.84.4-3~deb13u1` | 2.84.4-3~deb13u2 |
| CRITICAL | trivy-image | CVE-2026-58016 | `gir1.2-glib-2.0@2.84.4-3~deb13u1` | 2.84.4-3~deb13u4 |
| CRITICAL | trivy-image | CVE-2025-14087 | `gir1.2-glib-2.0-dev@2.84.4-3~deb13u1` | 2.84.4-3~deb13u2 |
| CRITICAL | trivy-image | CVE-2026-58016 | `gir1.2-glib-2.0-dev@2.84.4-3~deb13u1` | 2.84.4-3~deb13u4 |
| CRITICAL | trivy-image | CVE-2025-14087 | `girepository-tools@2.84.4-3~deb13u1` | 2.84.4-3~deb13u2 |
| CRITICAL | trivy-image | CVE-2026-58016 | `girepository-tools@2.84.4-3~deb13u1` | 2.84.4-3~deb13u4 |
| CRITICAL | trivy-image | CVE-2026-22770 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u5 |
| CRITICAL | trivy-image | CVE-2026-23876 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u5 |
| CRITICAL | trivy-image | CVE-2026-25897 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25898 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25968 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25971 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25983 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25986 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25987 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-26284 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-56367 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u11 |
| CRITICAL | trivy-image | CVE-2026-56372 | `imagemagick@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u12 |
| CRITICAL | trivy-image | CVE-2026-22770 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u5 |
| CRITICAL | trivy-image | CVE-2026-23876 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u5 |
| CRITICAL | trivy-image | CVE-2026-25897 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25898 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25968 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25971 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25983 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25986 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |
| CRITICAL | trivy-image | CVE-2026-25987 | `imagemagick-7-common@8:7.1.1.43+dfsg1-1+deb13u2` | 8:7.1.1.43+dfsg1-1+deb13u6 |

14767 autres constats dans le rapport JSON.
