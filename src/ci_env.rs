//! CI-provided environment names are opt-in proof inputs.
//!
//! Provider-specific namespaces are recognisable without a marker. Generic names are
//! classified only when the relevant provider has identified itself in the environment.

use std::collections::BTreeSet;

/// Each of these names identifies a CI environment on its own.
const RUNNER_MARKERS: &[&str] = &[
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "CODEBUILD_BUILD_ID",
    "BITBUCKET_BUILD_NUMBER",
    "CIRCLECI",
    "CIRRUS_CI",
    "VERCEL",
    "NETLIFY",
    "CF_PAGES",
    "BUILDKITE",
    "TRAVIS",
    "TF_BUILD",
    "DRONE",
    "WOODPECKER",
    "SEMAPHORE",
    "APPVEYOR",
    "BITRISE_IO",
    "CLOUD_BUILD",
    "GOOGLE_CLOUD_BUILD",
    "CM_BUILD_ID",
    "HUDSON_URL",
    "HUDSON_HOME",
];

const CLOUD_BUILD_MARKERS: &[&str] = &["BUILD_ID", "PROJECT_ID", "PROJECT_NUMBER", "LOCATION"];

/// Capture marker names, not their values, once for a proof decision.
pub(crate) fn markers() -> BTreeSet<String> {
    let mut markers = crate::volatile::markers_set();
    markers.extend(
        RUNNER_MARKERS
            .iter()
            .chain(CLOUD_BUILD_MARKERS)
            .filter(|name| std::env::var_os(name).is_some())
            .map(|name| (*name).to_owned()),
    );
    markers
}

/// These providers also have the stricter repository-only evidence rule on opt-in.
pub(crate) fn runner_metadata(name: &str) -> bool {
    [
        "GITHUB_",
        "ACTIONS_",
        "RUNNER_",
        "NSC_",
        "NAMESPACE_",
        "CI_",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

pub(crate) fn is_ci(name: &str, markers: &BTreeSet<String>) -> bool {
    if runner_metadata(name)
        || RUNNER_MARKERS.contains(&name)
        || [
            "GITLAB_",
            "CIRCLE_",
            "CIRCLECI_",
            "CIRRUS_",
            "HUDSON_",
            "VERCEL_",
            "NETLIFY_",
            "CF_PAGES_",
            "HARNESS_",
            "NEVERCODE_",
            "XCS_",
            "BUILDKITE_",
            "TRAVIS_",
            "JENKINS_",
            "BITBUCKET_",
            "TEAMCITY_",
            "CODEBUILD_",
            "CLOUD_BUILD_",
            "DRONE_",
            "WOODPECKER_",
            "SEMAPHORE_",
            "APPVEYOR_",
            "BITRISE_",
            "CODEMAGIC_",
            "bamboo_",
            "BAMBOO_",
            "GO_PIPELINE_",
            "GO_STAGE_",
            "GO_JOB_",
            "GO_SERVER_",
            "GO_REVISION_",
            "GO_FROM_REVISION_",
            "GO_TO_REVISION_",
            "GO_DEPENDENCY_LABEL_",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || matches!(name, "GO_REVISION" | "GO_FROM_REVISION" | "GO_TO_REVISION")
    {
        return true;
    }

    let has = |marker: &str| markers.contains(marker);
    let jenkins =
        has("JENKINS_URL") || has("JENKINS_HOME") || has("HUDSON_URL") || has("HUDSON_HOME");
    let teamcity = has("TEAMCITY_VERSION");
    let azure = has("TF_BUILD");
    // Cloud Build's automapSubstitutions exports these four built-ins together.
    // An isolated BUILD_ID or PROJECT_ID is ordinary application configuration.
    let cloud_build = has("CLOUD_BUILD")
        || has("GOOGLE_CLOUD_BUILD")
        || CLOUD_BUILD_MARKERS.iter().all(|marker| has(marker));

    if name == "HOSTNAME" {
        return jenkins
            || teamcity
            || cloud_build
            || has("NAMESPACE_GITHUB_RUNTIME")
            || RUNNER_MARKERS.iter().any(|marker| has(marker));
    }

    ((jenkins || teamcity) && ["BUILD_ID", "BUILD_NUMBER", "BUILD_URL"].contains(&name))
        || (jenkins
            && [
                "BUILD_TAG",
                "EXECUTOR_NUMBER",
                "JOB_NAME",
                "JOB_BASE_NAME",
                "JOB_URL",
                "NODE_NAME",
                "WORKSPACE",
                "GIT_COMMIT",
                "GIT_PREVIOUS_COMMIT",
                "GIT_PREVIOUS_SUCCESSFUL_COMMIT",
                "GIT_BRANCH",
                "GIT_URL",
                "BRANCH_NAME",
                "TAG_NAME",
                "NODE_LABELS",
                "STAGE_NAME",
                "CHANGE_ID",
                "CHANGE_TARGET",
                "CHANGE_BRANCH",
            ]
            .contains(&name))
        || (teamcity && (name == "BUILD_VCS_NUMBER" || name.starts_with("BUILD_VCS_NUMBER_")))
        || (has("NETLIFY")
            && [
                "BUILD_ID",
                "COMMIT_REF",
                "CACHED_COMMIT_REF",
                "DEPLOY_ID",
                "DEPLOY_URL",
                "DEPLOY_PRIME_URL",
                "BRANCH",
                "HEAD",
                "CONTEXT",
                "PULL_REQUEST",
                "REVIEW_ID",
            ]
            .contains(&name))
        || (azure
            && ([
                "BUILD_BUILDID",
                "BUILD_BUILDNUMBER",
                "BUILD_BUILDURI",
                "BUILD_SOURCEBRANCH",
                "BUILD_SOURCEBRANCHNAME",
                "BUILD_SOURCEVERSION",
                "BUILD_SOURCEVERSIONMESSAGE",
                "BUILD_SOURCESDIRECTORY",
                "BUILD_REASON",
                "BUILD_DEFINITIONNAME",
                "BUILD_DEFINITIONVERSION",
                "BUILD_ARTIFACTSTAGINGDIRECTORY",
                "BUILD_BINARIESDIRECTORY",
                "BUILD_STAGINGDIRECTORY",
                "SYSTEM_ACCESSTOKEN",
                "SYSTEM_DEFAULTWORKINGDIRECTORY",
                "SYSTEM_TEAMPROJECT",
                "SYSTEM_TEAMPROJECTID",
                "SYSTEM_COLLECTIONURI",
                "SYSTEM_DEFINITIONID",
                "SYSTEM_PLANID",
                "SYSTEM_TIMELINEID",
                "PIPELINE_WORKSPACE",
                "AGENT_ID",
                "AGENT_NAME",
                "AGENT_OS",
                "AGENT_OSARCHITECTURE",
                "AGENT_MACHINENAME",
                "AGENT_HOMEDIRECTORY",
                "AGENT_TOOLSDIRECTORY",
                "AGENT_TEMPDIRECTORY",
                "AGENT_BUILDDIRECTORY",
                "AGENT_WORKFOLDER",
                "AGENT_VERSION",
            ]
            .contains(&name)
                || [
                    "BUILD_REPOSITORY_",
                    "BUILD_REQUESTEDFOR",
                    "BUILD_TRIGGEREDBY_",
                    "SYSTEM_JOB",
                    "SYSTEM_STAGE",
                    "SYSTEM_PULLREQUEST_",
                    "SYSTEM_PHASE",
                    "RELEASE_RELEASE",
                    "RELEASE_DEPLOYMENT",
                    "RELEASE_ARTIFACTS_",
                ]
                .iter()
                .any(|prefix| name.starts_with(prefix))))
        || (cloud_build
            && [
                "BUILD_ID",
                "PROJECT_ID",
                "PROJECT_NUMBER",
                "LOCATION",
                "TRIGGER_NAME",
                "TRIGGER_BUILD_CONFIG_PATH",
                "SERVICE_ACCOUNT_EMAIL",
                "SERVICE_ACCOUNT",
                "REF_NAME",
                "REPO_FULL_NAME",
                "_HEAD_BRANCH",
                "_BASE_BRANCH",
                "_HEAD_REPO_URL",
                "_PR_NUMBER",
                "COMMIT_SHA",
                "SHORT_SHA",
                "REVISION_ID",
                "REPO_NAME",
                "BRANCH_NAME",
                "TAG_NAME",
            ]
            .contains(&name))
        || (has("CM_BUILD_ID") && (name.starts_with("CM_") || name.starts_with("FCI_")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(name: &str) -> BTreeSet<String> {
        BTreeSet::from([name.to_owned()])
    }

    #[test]
    fn distinctive_provider_names_need_no_marker() {
        let markers = BTreeSet::new();
        for name in [
            "CI",
            "CI_JOB_ID",
            "GITHUB_EVENT_PATH",
            "GITLAB_USER_LOGIN",
            "NSC_INSTANCE_ID",
            "CIRCLE_WORKFLOW_ID",
            "CIRRUS_CHANGE_IN_REPO",
            "VERCEL_GIT_COMMIT_SHA",
            "NETLIFY",
            "CF_PAGES_COMMIT_SHA",
            "HARNESS_BUILD_ID",
            "BUILDKITE_BRANCH",
            "TRAVIS_BUILD_ID",
            "JENKINS_URL",
            "BITBUCKET_COMMIT",
            "TEAMCITY_VERSION",
            "CODEBUILD_BUILD_ID",
            "CLOUD_BUILD",
            "GOOGLE_CLOUD_BUILD",
            "CLOUD_BUILD_STEP_ID",
            "DRONE_BUILD_NUMBER",
            "WOODPECKER_BUILD_NUMBER",
            "SEMAPHORE_JOB_ID",
            "APPVEYOR_BUILD_ID",
            "BITRISE_BUILD_NUMBER",
            "CM_BUILD_ID",
            "bamboo_buildNumber",
            "GO_PIPELINE_COUNTER",
            "GO_REVISION",
        ] {
            assert!(is_ci(name, &markers), "{name}");
        }
    }

    #[test]
    fn generic_provider_names_require_their_own_marker() {
        for (name, provider) in [
            ("BUILD_NUMBER", "JENKINS_URL"),
            ("GIT_COMMIT", "JENKINS_HOME"),
            ("BUILD_VCS_NUMBER_ROOT", "TEAMCITY_VERSION"),
            ("BUILD_SOURCEVERSION", "TF_BUILD"),
            ("COMMIT_REF", "NETLIFY"),
            ("BUILD_TAG", "HUDSON_URL"),
            ("SYSTEM_JOBID", "TF_BUILD"),
            ("AGENT_ID", "TF_BUILD"),
            ("BUILD_ID", "CLOUD_BUILD"),
            ("COMMIT_SHA", "GOOGLE_CLOUD_BUILD"),
            ("CM_BRANCH", "CM_BUILD_ID"),
        ] {
            assert!(!is_ci(name, &BTreeSet::new()), "{name}");
            assert!(is_ci(name, &marker(provider)), "{name} with {provider}");
        }
    }

    #[test]
    fn cloud_build_automatic_substitutions_identify_the_runner() {
        let mut builtins = BTreeSet::from([
            "BUILD_ID".to_owned(),
            "PROJECT_ID".to_owned(),
            "PROJECT_NUMBER".to_owned(),
            "LOCATION".to_owned(),
        ]);
        for name in [
            "BUILD_ID",
            "PROJECT_ID",
            "COMMIT_SHA",
            "REF_NAME",
            "REPO_FULL_NAME",
            "_PR_NUMBER",
        ] {
            assert!(is_ci(name, &builtins), "{name}");
        }
        assert!(is_ci("HOSTNAME", &builtins));
        builtins.remove("LOCATION");
        assert!(!is_ci("HOSTNAME", &builtins));
        assert!(!is_ci("BUILD_ID", &builtins));
        assert!(!is_ci("COMMIT_SHA", &builtins));
    }

    #[test]
    fn hostname_is_runner_metadata_only_in_ci() {
        for provider in [
            "CI",
            "GITHUB_ACTIONS",
            "NAMESPACE_GITHUB_RUNTIME",
            "GITLAB_CI",
            "JENKINS_URL",
            "TEAMCITY_VERSION",
            "TF_BUILD",
            "CODEBUILD_BUILD_ID",
            "BUILDKITE",
        ] {
            assert!(is_ci("HOSTNAME", &marker(provider)), "{provider}");
            assert!(!is_ci("APP_HOSTNAME", &marker(provider)), "{provider}");
        }
        assert!(!is_ci("HOSTNAME", &BTreeSet::new()));
        assert!(!is_ci("HOSTNAME", &marker("STY")));
    }

    #[test]
    fn ordinary_names_are_not_ci() {
        for name in [
            "BUILD_MODE",
            "GIT_CONFIG_GLOBAL",
            "SYSTEM_COLOR",
            "AGENT_TIMEOUT",
            "GO_HOME",
            "AWS_REGION",
            "PATH",
            "STOOP_CACHE_DIR",
            "INVOCATION_ID",
            "JOURNAL_STREAM",
        ] {
            assert!(!is_ci(name, &BTreeSet::new()), "{name}");
            assert!(!is_ci(name, &marker("TF_BUILD")), "{name}");
        }
        assert!(!is_ci("GIT_COMMIT", &marker("TF_BUILD")));
        assert!(!is_ci("AWS_REGION", &marker("CLOUD_BUILD")));
    }
}
