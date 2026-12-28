//! Docker container and image management API.

use std::time::Duration;

use crate::client::UgosClient;
use crate::error::{Result, UgosError};
use crate::types::common::ResultWrapper;
use crate::types::docker::{
    ComposeProject, ComposeProjectPage, Container, ContainerDetail, ContainerPage, DockerImage,
    DockerOverview, ImagePage, Mirror, RegistryCredentials,
};

/// How long to keep polling for a container that UGOS is still creating
/// asynchronously (e.g. pulling an image) before giving up.
const CREATE_POLL_ATTEMPTS: u32 = 30;
const CREATE_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Docker management operations on a UGOS NAS.
#[allow(clippy::module_name_repetitions)]
pub trait DockerApi {
    // ── Overview ────────────────────────────────────────────────────

    /// Get Docker engine overview (container/image counts, resource usage).
    fn docker_overview(&self) -> impl Future<Output = Result<DockerOverview>> + Send;

    /// Get Docker engine status ("online" / "offline").
    fn docker_engine_status(&self) -> impl Future<Output = Result<String>> + Send;

    // ── Containers ──────────────────────────────────────────────────

    /// List containers with pagination.
    fn container_list(
        &self,
        page: u32,
        page_size: u32,
    ) -> impl Future<Output = Result<ContainerPage>> + Send;

    /// Show detailed container configuration.
    fn container_show(&self, id: &str) -> impl Future<Output = Result<ContainerDetail>> + Send;

    /// Create a container from a detail spec.
    fn container_create(&self, spec: &ContainerDetail) -> impl Future<Output = Result<()>> + Send;

    /// Start a container.
    fn container_start(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Stop a container.
    fn container_stop(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Restart a container.
    fn container_restart(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Kill a container.
    fn container_kill(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Remove a container.
    fn container_remove(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Update a container.
    fn container_update(&self, spec: &ContainerDetail) -> impl Future<Output = Result<()>> + Send;

    /// Clone a container.
    fn container_clone(&self, id: &str, new_name: &str) -> impl Future<Output = Result<()>> + Send;

    /// Batch operate on containers (start/stop/restart/remove).
    fn container_batch(
        &self,
        ids: &[String],
        action: &str,
    ) -> impl Future<Output = Result<()>> + Send;

    // ── Images ──────────────────────────────────────────────────────

    /// List local Docker images.
    fn docker_image_list(
        &self,
        page: u32,
        page_size: u32,
    ) -> impl Future<Output = Result<ImagePage>> + Send;

    /// Search Docker Hub for images.
    fn docker_image_search(
        &self,
        name: &str,
        page: u32,
        page_size: u32,
    ) -> impl Future<Output = Result<Vec<DockerImage>>> + Send;

    /// Pull/download an image.
    fn docker_image_download(
        &self,
        image: &str,
        tag: &str,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Delete an image.
    fn docker_image_delete(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Export an image to a path on the NAS.
    fn docker_image_export(&self, id: &str, path: &str) -> impl Future<Output = Result<()>> + Send;

    /// Load an image from a URL.
    fn docker_image_load_url(&self, url: &str) -> impl Future<Output = Result<()>> + Send;

    /// Load an image from a NAS path.
    fn docker_image_load_path(&self, path: &str) -> impl Future<Output = Result<()>> + Send;

    // ── Registry ────────────────────────────────────────────────────

    /// List configured mirror sources.
    fn mirror_list(&self) -> impl Future<Output = Result<Vec<Mirror>>> + Send;

    /// Add a mirror source.
    ///
    /// `credentials` store a registry login with the source, which UGOS needs
    /// to pull from a private registry such as `ghcr.io`.
    fn mirror_add(
        &self,
        alias: &str,
        address: &str,
        credentials: Option<&RegistryCredentials>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Delete a mirror source.
    fn mirror_delete(&self, id: i64) -> impl Future<Output = Result<()>> + Send;

    /// Switch active mirror source.
    fn mirror_switch(&self, id: i64) -> impl Future<Output = Result<()>> + Send;

    // ── Compose ─────────────────────────────────────────────────────

    /// List offline containers for a compose project.
    fn compose_containers(
        &self,
        project: &str,
    ) -> impl Future<Output = Result<serde_json::Value>> + Send;

    /// Create a compose project from raw `docker-compose.yml` content.
    ///
    /// `path` is the NAS filesystem path the project's compose file and any
    /// bind-mounted state live under (e.g. `/volume1/docker/<name>`) — the
    /// UGOS UI derives this from `GetDockerSharedFolder` + the project name,
    /// but any writable path is accepted.
    fn project_create(
        &self,
        name: &str,
        path: &str,
        compose_content: &str,
        run: bool,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Recreate a compose project with new `docker-compose.yml` content
    /// (`docker compose up -d`): what the UGOS UI calls "recreate".
    ///
    /// `latest_images` makes UGOS pull the images again first.
    fn project_update(
        &self,
        name: &str,
        compose_content: &str,
        latest_images: bool,
    ) -> impl Future<Output = Result<()>> + Send;

    /// List all compose projects.
    fn project_list(&self) -> impl Future<Output = Result<Vec<ComposeProject>>> + Send;

    /// Show details of a single compose project.
    fn project_show(&self, name: &str) -> impl Future<Output = Result<ComposeProject>> + Send;

    /// Start a stopped compose project.
    fn project_start(&self, name: &str) -> impl Future<Output = Result<()>> + Send;

    /// Stop a running compose project (containers remain, not removed).
    fn project_stop(&self, name: &str) -> impl Future<Output = Result<()>> + Send;

    /// Restart a compose project.
    fn project_restart(&self, name: &str) -> impl Future<Output = Result<()>> + Send;

    /// Remove a compose project (`docker compose down`).
    ///
    /// `del_images` also removes the images pulled for the project.
    fn project_remove(
        &self,
        name: &str,
        del_images: bool,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Check whether a compose project name is available.
    fn project_check_name(&self, name: &str) -> impl Future<Output = Result<bool>> + Send;

    /// Get the shared-folder root compose projects are stored under
    /// (e.g. `/volume1/docker`).
    fn project_shared_folder(&self) -> impl Future<Output = Result<String>> + Send;

    // ── Proxy ───────────────────────────────────────────────────────

    /// Get HTTP proxy configuration.
    fn docker_proxy_get(&self) -> impl Future<Output = Result<serde_json::Value>> + Send;

    /// Set HTTP proxy configuration.
    fn docker_proxy_set(
        &self,
        proxy: &serde_json::Value,
    ) -> impl Future<Output = Result<()>> + Send;
}

impl DockerApi for UgosClient {
    // ── Overview ────────────────────────────────────────────────────

    async fn docker_overview(&self) -> Result<DockerOverview> {
        self.get("docker/view/ObtainOverviewInfo").await
    }

    async fn docker_engine_status(&self) -> Result<String> {
        let resp: ResultWrapper<String> = self.get("docker/view/GetEngineStatus").await?;
        Ok(resp.result)
    }

    // ── Containers ──────────────────────────────────────────────────

    async fn container_list(&self, page: u32, page_size: u32) -> Result<ContainerPage> {
        let body = serde_json::json!({"pageNum": page, "pageSize": page_size});
        self.post("docker/container/ContainerListV2", &body).await
    }

    async fn container_show(&self, id: &str) -> Result<ContainerDetail> {
        self.get_with_params("docker/container/GetContainerById", &[("containerId", id)])
            .await
    }

    async fn container_create(&self, spec: &ContainerDetail) -> Result<()> {
        let result: Result<serde_json::Value> =
            self.post("docker/container/CreateContainer", spec).await;
        match result {
            Ok(_) => Ok(()),
            // UGOS acks a create that needs to pull the image first with this
            // exact message instead of a normal success response — the
            // container actually does get created a few seconds later once
            // the pull finishes, so poll for it rather than reporting a
            // false failure. See docker.md's CreateContainer notes.
            Err(UgosError::OperationFailed(msg)) if msg.contains("will take a long time") => {
                self.wait_for_container(&spec.container_name).await
            }
            Err(e) => Err(e),
        }
    }

    async fn container_start(&self, id: &str) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/container/StartContainer", &[("containerId", id)])
            .await?;
        Ok(())
    }

    async fn container_stop(&self, id: &str) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/container/StopContainer", &[("containerId", id)])
            .await?;
        Ok(())
    }

    async fn container_restart(&self, id: &str) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/container/RestartContainer", &[("containerId", id)])
            .await?;
        Ok(())
    }

    async fn container_kill(&self, id: &str) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/container/ContainerKill", &[("containerId", id)])
            .await?;
        Ok(())
    }

    async fn container_remove(&self, id: &str) -> Result<()> {
        let body = serde_json::json!({"containerId": id});
        let _: serde_json::Value = self.post("docker/container/RemoveContainer", &body).await?;
        Ok(())
    }

    async fn container_update(&self, spec: &ContainerDetail) -> Result<()> {
        let _: serde_json::Value = self.post("docker/container/UpdateContainer", spec).await?;
        Ok(())
    }

    async fn container_clone(&self, id: &str, new_name: &str) -> Result<()> {
        let body = serde_json::json!({"containerId": id, "containerName": new_name});
        let _: serde_json::Value = self.post("docker/container/CloneContainer", &body).await?;
        Ok(())
    }

    async fn container_batch(&self, ids: &[String], action: &str) -> Result<()> {
        let body = serde_json::json!({"containerIds": ids, "operate": action});
        let _: serde_json::Value = self
            .post("docker/container/BatchOperateContainer", &body)
            .await?;
        Ok(())
    }

    // ── Images ──────────────────────────────────────────────────────

    async fn docker_image_list(&self, page: u32, page_size: u32) -> Result<ImagePage> {
        let body = serde_json::json!({"pageNum": page, "pageSize": page_size});
        self.post("docker/image/ShowLocalImageV2", &body).await
    }

    async fn docker_image_search(
        &self,
        name: &str,
        page: u32,
        page_size: u32,
    ) -> Result<Vec<DockerImage>> {
        let resp: ResultWrapper<Vec<DockerImage>> = self
            .get_with_params(
                "docker/image/SearchImage",
                &[
                    ("name", name),
                    ("pageNum", &page.to_string()),
                    ("pageSize", &page_size.to_string()),
                ],
            )
            .await?;
        Ok(resp.result)
    }

    async fn docker_image_download(&self, image: &str, tag: &str) -> Result<()> {
        let body = download_image_body(image, tag);
        let _: serde_json::Value = self.post("docker/image/DownloadImage", &body).await?;
        Ok(())
    }

    async fn docker_image_delete(&self, id: &str) -> Result<()> {
        // UGOS answers success to this and keeps the image; use
        // `ops::dockerimages::remove`, which goes through BatchDeleteImage.
        let body = serde_json::json!({"id": id});
        let _: serde_json::Value = self.post("docker/image/DeleteImage", &body).await?;
        Ok(())
    }

    async fn docker_image_export(&self, id: &str, path: &str) -> Result<()> {
        let body = serde_json::json!({"id": id, "path": path});
        let _: serde_json::Value = self.post("docker/image/ImageExport", &body).await?;
        Ok(())
    }

    async fn docker_image_load_url(&self, url: &str) -> Result<()> {
        let body = serde_json::json!({"url": url});
        let _: serde_json::Value = self.post("docker/image/LoadUrl", &body).await?;
        Ok(())
    }

    async fn docker_image_load_path(&self, path: &str) -> Result<()> {
        let body = serde_json::json!({"path": path});
        let _: serde_json::Value = self.post("docker/image/LoadPath", &body).await?;
        Ok(())
    }

    // ── Registry ────────────────────────────────────────────────────

    async fn mirror_list(&self) -> Result<Vec<Mirror>> {
        let resp: ResultWrapper<Vec<Mirror>> = self.get("docker/view/ShowMirrorList").await?;
        Ok(resp.result)
    }

    async fn mirror_add(
        &self,
        alias: &str,
        address: &str,
        credentials: Option<&RegistryCredentials>,
    ) -> Result<()> {
        let body = mirror_add_body(alias, address, credentials);
        let _: serde_json::Value = self.post("docker/view/AddMirrorSource", &body).await?;
        Ok(())
    }

    async fn mirror_delete(&self, id: i64) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/view/DeleteMirror", &[("id", &id.to_string())])
            .await?;
        Ok(())
    }

    async fn mirror_switch(&self, id: i64) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/view/SwitchMirrorSource", &[("id", &id.to_string())])
            .await?;
        Ok(())
    }

    // ── Compose ─────────────────────────────────────────────────────

    async fn compose_containers(&self, project: &str) -> Result<serde_json::Value> {
        self.get_with_params(
            "docker/compose/ShowOfflineContainers",
            &[("projectName", project)],
        )
        .await
    }

    async fn project_create(
        &self,
        name: &str,
        path: &str,
        compose_content: &str,
        run: bool,
    ) -> Result<()> {
        let body = serde_json::json!({
            "projectName": name,
            "projectPath": path,
            "projectContent": compose_content,
            "runProject": run,
            "cols": 60,
            "latestImages": false,
        });
        let _: serde_json::Value = self.post("docker/compose/CreateProject", &body).await?;
        Ok(())
    }

    async fn project_update(
        &self,
        name: &str,
        compose_content: &str,
        latest_images: bool,
    ) -> Result<()> {
        let body = update_project_body(name, compose_content, latest_images);
        let _: serde_json::Value = self.post("docker/compose/UpdateProject", &body).await?;
        Ok(())
    }

    async fn project_list(&self) -> Result<Vec<ComposeProject>> {
        let page: ComposeProjectPage = self
            .post("docker/compose/GetProjectListV3", &project_listing_body())
            .await?;
        Ok(page.list.unwrap_or_default())
    }

    async fn project_show(&self, name: &str) -> Result<ComposeProject> {
        self.get_with_params("docker/compose/GetProjectInfoV2", &[("projectName", name)])
            .await
    }

    async fn project_start(&self, name: &str) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/compose/StartProject", &[("projectName", name)])
            .await?;
        Ok(())
    }

    async fn project_stop(&self, name: &str) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/compose/StopProject", &[("projectName", name)])
            .await?;
        Ok(())
    }

    async fn project_restart(&self, name: &str) -> Result<()> {
        let _: serde_json::Value = self
            .get_with_params("docker/compose/RestartProject", &[("projectName", name)])
            .await?;
        Ok(())
    }

    async fn project_remove(&self, name: &str, del_images: bool) -> Result<()> {
        let body = serde_json::json!({"projectName": name, "delImages": del_images});
        let _: serde_json::Value = self.post("docker/compose/DownProject", &body).await?;
        Ok(())
    }

    async fn project_check_name(&self, name: &str) -> Result<bool> {
        let resp: ResultWrapper<bool> = self
            .get_with_params("docker/compose/CheckProjectName", &[("name", name)])
            .await?;
        Ok(resp.result)
    }

    async fn project_shared_folder(&self) -> Result<String> {
        let resp: ResultWrapper<String> = self.get("docker/compose/GetDockerSharedFolder").await?;
        Ok(resp.result)
    }

    // ── Proxy ───────────────────────────────────────────────────────

    async fn docker_proxy_get(&self) -> Result<serde_json::Value> {
        self.get("docker/view/GetHttpProxy").await
    }

    async fn docker_proxy_set(&self, proxy: &serde_json::Value) -> Result<()> {
        let _: serde_json::Value = self.post("docker/view/SetHttpProxy", proxy).await?;
        Ok(())
    }
}

impl UgosClient {
    /// Fetch an unfiltered listing that can establish absence for guard actions.
    ///
    /// # Errors
    ///
    /// Rejects missing totals, incomplete lists and unnamed projects.
    pub async fn complete_project_list(&self) -> Result<Vec<ComposeProject>> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Listing {
            original_total: i64,
            list: Vec<ComposeProject>,
        }
        let page: Listing = self
            .post("docker/compose/GetProjectListV3", &project_listing_body())
            .await?;
        complete_projects(ComposeProjectPage {
            original_total: page.original_total,
            list: Some(page.list),
        })
    }

    /// Every container on the NAS, for guard checks that join on their ids.
    ///
    /// # Errors
    ///
    /// Rejects a list that does not add up to UGOS's own total, a container
    /// without an id and an id listed twice.
    pub async fn complete_container_list(&self) -> Result<Vec<Container>> {
        const PAGE: u32 = 100;
        const MAX_PAGES: u32 = 50;
        let mut all: Vec<Container> = Vec::new();
        for number in 1..=MAX_PAGES {
            let page = self.container_list(number, PAGE).await?;
            let rows = page.result.unwrap_or_default();
            let last = rows.is_empty();
            all.extend(rows);
            if last || usize::try_from(page.original_total).is_ok_and(|n| all.len() >= n) {
                return complete_containers(page.original_total, all);
            }
        }
        complete_containers(-1, all)
    }

    /// Poll the container list until `name` appears, for containers UGOS is
    /// still creating asynchronously in the background.
    async fn wait_for_container(&self, name: &str) -> Result<()> {
        for _ in 0..CREATE_POLL_ATTEMPTS {
            tokio::time::sleep(CREATE_POLL_INTERVAL).await;
            let page: ContainerPage = self.container_list(1, 100).await?;
            if page
                .result
                .unwrap_or_default()
                .iter()
                .any(|c| c.name == name)
            {
                return Ok(());
            }
        }
        Err(UgosError::OperationFailed(format!(
            "container '{name}' still not visible after {}s — image pull may still be in \
             progress; check `docker ps`",
            u64::from(CREATE_POLL_ATTEMPTS) * CREATE_POLL_INTERVAL.as_secs()
        )))
    }
}

/// Request body of `UpdateProject`, as the web UI's "recreate" dialog sends it.
/// `runProject` is always true: recreating without starting is not offered.
fn update_project_body(
    name: &str,
    compose_content: &str,
    latest_images: bool,
) -> serde_json::Value {
    serde_json::json!({
        "projectName": name,
        "projectContent": compose_content,
        "runProject": true,
        "cols": 60,
        "latestImages": latest_images,
    })
}

/// Request body of `AddMirrorSource`. The login fields are only sent when
/// credentials are given, so a plain source keeps the shape it always had.
fn mirror_add_body(
    alias: &str,
    address: &str,
    credentials: Option<&RegistryCredentials>,
) -> serde_json::Value {
    credentials.map_or_else(
        || serde_json::json!({"alias": alias, "address": address}),
        |credentials| {
            serde_json::json!({
                "alias": alias,
                "address": address,
                "userName": credentials.user_name,
                "password": credentials.password,
            })
        },
    )
}

/// Request body of `DownloadImage`. UGOS reads the tag from `version`; a `tag`
/// field is ignored and the pull falls back to `latest`.
fn download_image_body(image: &str, tag: &str) -> serde_json::Value {
    serde_json::json!({"name": image, "version": tag})
}

fn project_listing_body() -> serde_json::Value {
    serde_json::json!({
        "projectName": "",
        "projectFilter": {
            "projectStatusFilter": [],
            "projectTypeFilter": [],
            "projectHasUpFilter": [],
        },
        "projectSort": {"projectSortEnum": 1, "projectSortOrder": 0},
    })
}

// Missing or truncated results cannot establish that a project is absent.
fn complete_projects(page: ComposeProjectPage) -> Result<Vec<ComposeProject>> {
    let incomplete = || UgosError::OperationFailed("incomplete project listing".into());
    let projects = page.list.ok_or_else(incomplete)?;
    if usize::try_from(page.original_total).ok() != Some(projects.len())
        || projects.iter().any(|p| p.name.trim().is_empty())
    {
        return Err(incomplete());
    }
    Ok(projects)
}

fn complete_containers(total: i64, containers: Vec<Container>) -> Result<Vec<Container>> {
    let ids: std::collections::BTreeSet<_> = containers.iter().map(|c| &c.container_id).collect();
    if usize::try_from(total).ok() != Some(containers.len())
        || ids.len() != containers.len()
        || ids.iter().any(|id| id.trim().is_empty())
    {
        return Err(UgosError::OperationFailed(
            "incomplete container listing".into(),
        ));
    }
    Ok(containers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_listing_does_not_prove_absence() {
        assert!(
            complete_projects(ComposeProjectPage {
                original_total: 0,
                list: None
            })
            .is_err()
        );
        assert!(
            complete_projects(ComposeProjectPage {
                original_total: 1,
                list: Some(vec![])
            })
            .is_err()
        );
        assert!(
            complete_projects(ComposeProjectPage {
                original_total: 0,
                list: Some(vec![])
            })
            .is_ok()
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn direct_project_command_renews_a_rejected_session() {
        use crate::test_support::{Mock, Script, SecondKey, lock, rsa_pem};
        let _guard = lock().await;
        let mock = Mock::spawn(Script {
            requires_otp: false,
            first_public_key: rsa_pem().to_owned(),
            second_public_key: SecondKey::Omit,
            token_id: String::new(),
            expire_once: true,
            advance_clock_to: None,
        });
        let client = UgosClient::connect_for_test(
            mock.base_url(),
            crate::Credentials {
                username: "admin".into(),
                password: "example".into(),
                otp: None,
                otp_secret: None,
            },
        )
        .await
        .unwrap();
        client.project_start("dev").await.unwrap();
        let _ = client.get::<serde_json::Value>("test/barrier").await;
        assert_eq!(mock.ending_with("/docker/compose/StartProject").len(), 2);
        assert_eq!(mock.ending_with("/verify/login").len(), 2);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn incomplete_or_ambiguous_container_listings_are_rejected() {
        let list = |ids: &[&str]| -> Vec<Container> {
            ids.iter()
                .map(|id| serde_json::from_value(serde_json::json!({"containerId": id})).unwrap())
                .collect()
        };
        assert_eq!(complete_containers(2, list(&["a", "b"])).unwrap().len(), 2);
        assert!(complete_containers(3, list(&["a", "b"])).is_err());
        assert!(complete_containers(-1, list(&[])).is_err());
        assert!(complete_containers(2, list(&["a", "a"])).is_err());
        assert!(complete_containers(2, list(&["a", ""])).is_err());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn guarded_project_mutations_are_never_replayed_on_expiry() {
        use crate::test_support::{Mock, Script, SecondKey, lock, rsa_pem};
        let _guard = lock().await;
        for endpoint in [
            "CreateProject",
            "StartProject",
            "StopProject",
            "RestartProject",
            "UpdateProject",
            "DownProject",
        ] {
            let mock = Mock::spawn(Script {
                requires_otp: false,
                first_public_key: rsa_pem().to_owned(),
                second_public_key: SecondKey::Omit,
                token_id: String::new(),
                expire_once: true,
                advance_clock_to: None,
            });
            let client = UgosClient::connect_for_test(
                mock.base_url(),
                crate::Credentials {
                    username: "admin".into(),
                    password: "example".into(),
                    otp: None,
                    otp_secret: None,
                },
            )
            .await
            .unwrap();
            let client = client.without_reauthentication();
            let result = match endpoint {
                "CreateProject" => client.project_create("dev", "/dev", "{}", false).await,
                "StartProject" => client.project_start("dev").await,
                "StopProject" => client.project_stop("dev").await,
                "RestartProject" => client.project_restart("dev").await,
                "UpdateProject" => client.project_update("dev", "{}", false).await,
                _ => client.project_remove("dev", false).await,
            };
            assert!(matches!(result, Err(UgosError::LoginExpired)), "{endpoint}");
            let _ = client.get::<serde_json::Value>("test/barrier").await;
            assert_eq!(
                mock.ending_with(&format!("/docker/compose/{endpoint}"))
                    .len(),
                1
            );
            assert_eq!(mock.ending_with("/verify/login").len(), 1);
        }
    }

    #[test]
    fn update_project_body_matches_the_web_ui() {
        let body = update_project_body("legal-mcp", "services: {}", false);
        assert_eq!(
            body,
            serde_json::json!({
                "projectName": "legal-mcp",
                "projectContent": "services: {}",
                "runProject": true,
                "cols": 60,
                "latestImages": false,
            })
        );
    }

    #[test]
    fn mirror_add_body_without_credentials_has_no_login_fields() {
        let body = mirror_add_body("Mirror", "https://mirror.example/", None);
        assert_eq!(
            body,
            serde_json::json!({"alias": "Mirror", "address": "https://mirror.example/"})
        );
    }

    #[test]
    fn mirror_add_body_carries_registry_login() {
        let credentials = RegistryCredentials {
            user_name: "metaneutrons".into(),
            password: "token".into(),
        };
        let body = mirror_add_body("GHCR", "https://ghcr.io/", Some(&credentials));
        assert_eq!(
            body,
            serde_json::json!({
                "alias": "GHCR",
                "address": "https://ghcr.io/",
                "userName": "metaneutrons",
                "password": "token",
            })
        );
    }

    #[test]
    fn registry_credentials_debug_hides_the_password() {
        let credentials = RegistryCredentials {
            user_name: "metaneutrons".into(),
            password: "hunter2".into(),
        };
        let shown = format!("{credentials:?}");
        assert!(shown.contains("metaneutrons"));
        assert!(!shown.contains("hunter2"));
    }

    #[test]
    fn download_image_body_names_the_tag_as_version() {
        let body = download_image_body("ghcr.io/example/app", "1.2.3");
        assert_eq!(
            body,
            serde_json::json!({"name": "ghcr.io/example/app", "version": "1.2.3"})
        );
    }
}
