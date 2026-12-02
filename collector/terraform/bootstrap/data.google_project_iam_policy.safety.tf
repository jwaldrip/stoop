data "google_project" "product" {
  project_id = var.project_id
}

data "google_project_iam_policy" "safety" {
  project = var.project_id

  lifecycle {
    postcondition {
      condition = alltrue(flatten([
        for binding in try(jsondecode(self.policy_data).bindings, []) : [
          for member in binding.members :
          member == "serviceAccount:${var.project_id}@appspot.gserviceaccount.com" || member == "serviceAccount:${data.google_project.product.number}-compute@developer.gserviceaccount.com" ? false :
          member == "serviceAccount:${module.contract.runtime_account_email}" ? binding.role == "roles/datastore.user" :
          startswith(member, "serviceAccount:firebase-adminsdk-") && endswith(member, "@${var.project_id}.iam.gserviceaccount.com") ? contains(["roles/firebase.sdkAdminServiceAgent", "roles/iam.serviceAccountTokenCreator"], binding.role) :
          (startswith(member, "serviceAccount:") && endswith(member, "@${var.project_id}.iam.gserviceaccount.com")) || member == "serviceAccount:${var.deployer_email}" ? (
            contains(module.contract.deployer_roles, binding.role) &&
            (binding.role != "roles/resourcemanager.projectIamAdmin" || try(binding.condition.expression, "") == module.contract.iam_grant_condition)
          ) : true
        ]
      ]))
      error_message = "Project IAM grants exceed the allowed service-account roles or lack the required IAM grant condition. Inherited and group grants are not inspected."
    }
  }
}
