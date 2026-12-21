# Sourced by preview and apply. Terraform records environment inputs as strings
# in the plan JSON, so pass the switches in a typed variable file.
write_runtime_inputs() {
  local passes=${STOOP_PASSES_PROVISIONED-false} enabled=${STOOP_PASSES_ENABLED-false}
  local reports=${TF_VAR_reports_provisioned-false} disabled=''
  [[ $passes == true || $passes == false ]] || { echo 'Invalid passes provisioning switch.' >&2; return 1; }
  [[ $enabled == true || $enabled == false ]] || { echo 'Invalid passes activation switch.' >&2; return 1; }
  [[ $reports == true || $reports == false ]] || { echo 'Invalid reports provisioning switch.' >&2; return 1; }
  if [[ $reports == false ]]; then
    export TF_VAR_reports_owners=""
    export TF_VAR_reports_repositories=""
    disabled=', "reports_publish_accepted": false, "reports_views_accepted": false'
  fi
  printf '{"passes_provisioned": %s, "passes_enabled": %s, "reports_provisioned": %s%s}\n' \
    "$passes" "$enabled" "$reports" "$disabled" > "$1"
}
