# Seules les images signées sont admises dans les espaces de noms marqués.
# Gabarit rempli par scripts/staging.sh (clé publique éphémère, registre de préproduction).
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata:
  name: images-signees
spec:
  validationActions: [Deny]
  failurePolicy: Fail
  webhookConfiguration: {timeoutSeconds: 30}
  matchConstraints:
    namespaceSelector: {matchLabels: {securenotes/signature: obligatoire}}
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods]}
  matchImageReferences: [{glob: "__REGISTRE__/*"}]
  # Registre HTTP sur un réseau Docker privé : préproduction uniquement.
  credentials: {allowInsecureRegistry: true}
  validationConfigurations: {mutateDigest: false, verifyDigest: true, required: true}
  attestors:
    - name: pipeline
      cosign:
        key:
          data: |
__CLE_PUBLIQUE__
        ctlog: {insecureIgnoreTlog: true, insecureIgnoreSCT: true}
  validations:
    - expression: images.containers.map(i, verifyImageSignatures(i, [attestors.pipeline])).all(n, n > 0)
      message: Image refusée, aucune signature valide du pipeline.
---
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: registres-autorises
spec:
  validationActions: [Deny]
  matchConstraints:
    namespaceSelector: {matchLabels: {securenotes/signature: obligatoire}}
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods]}
  validations:
    - expression: >-
        (object.spec.containers + object.spec.?initContainers.orValue([])
        + object.spec.?ephemeralContainers.orValue([])).all(c,
        c.image.startsWith("__REGISTRE__/") || c.image.startsWith("postgres:16-alpine@sha256:"))
      message: Image refusée, registre non autorisé.
