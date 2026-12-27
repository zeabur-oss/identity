#!/usr/bin/env bash
# Check the pod templates that the rendered Service selects.
set -euo pipefail
check_chart() {
  helm template test deploy/chart/identity "$@" --set global.domain=example.com \
    --set 'affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].key=storage,affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchExpressions[0].operator=Exists' |
    yq -o=json '.' | jq -es '
      (map(select(.kind == "Service")) | first.spec) as $service |
      $service.selector as $selector |
      (map(select(.kind == "Deployment")) | first.spec.template) as $server |
      ($service.ports[] | select(.name == "http").targetPort) as $port |
      def selected: .metadata.labels as $labels | all($selector | to_entries[]; $labels[.key] == .value);
      ($selector != null) and ($server | selected) and
      ($server.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[].matchExpressions[].key == "storage") and
      ($server.spec.containers[] |
        .readinessProbe.httpGet == {"path":"/readyz","port":$port} and
        any(.ports[]; .name == $port and .containerPort == 8080)) and
      (map(select(.kind == "Job") | .spec.template) |
        any(.spec.serviceAccountName == "zeabur-identity-setup") and
        any(.spec.serviceAccountName == "zeabur-identity-crds") and
        all((selected | not) and .spec.affinity == $server.spec.affinity))
    '
}

check_chart
check_chart --is-upgrade

helm template test deploy/chart/identity --set issuer=https://login.example.com:9443 |
  yq -o=json '.' | jq -es '
    (map(select(.kind == "Ingress")) | first.spec) as $ingress |
    ($ingress.rules | map(.host)) == ["login.example.com"] and
    ($ingress.tls | map(.hosts[])) == ["login.example.com"] and
    any(.[] | select(.kind == "Deployment").spec.template.spec.containers[].env[];
      .name == "ZEABUR_IDENTITY_ISSUER" and .value == "https://login.example.com:9443")
  '
