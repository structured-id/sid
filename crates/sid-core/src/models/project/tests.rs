use super::*;

#[test]
fn test_system_project() {
    let project = Project::system();
    assert_eq!(project.name, "SID");
    assert!(project.is_system);
    assert!(project.id.is_system());
    assert!(project.owner_id.is_none());
}

#[test]
fn test_new_project() {
    let owner = ProfileId::generate();
    let project = Project::new("My App", Some(owner));
    assert_eq!(project.name, "My App");
    assert!(!project.is_system);
    assert!(!project.id.is_system());
    assert_eq!(project.owner_id, Some(owner));
    assert!(project.description.is_empty());
}

#[test]
fn test_new_project_without_owner() {
    let project = Project::new("Shared", None);
    assert!(project.owner_id.is_none());
    assert!(!project.is_system);
}

#[test]
fn test_project_id_unique() {
    let id1 = ProjectId::generate();
    let id2 = ProjectId::generate();
    assert_ne!(id1, id2);
}

#[test]
fn test_system_project_id() {
    let id = ProjectId::SYSTEM;
    assert!(id.is_system());
    assert!(id.as_uuid().is_nil());
}

#[test]
fn test_regular_project_id_not_system() {
    let id = ProjectId::generate();
    assert!(!id.is_system());
}
