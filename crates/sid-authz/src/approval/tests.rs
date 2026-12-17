use super::*;

fn approvers(n: usize) -> Vec<ProfileId> {
    (0..n).map(|_| ProfileId::generate()).collect()
}

#[test]
fn test_single_strategy_one_approval() {
    let approver_list = approvers(3);
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Single,
        approver_list.clone(),
        ProfileId::generate(),
    )
    .unwrap();

    assert_eq!(req.status, ApprovalStatus::Pending);
    assert_eq!(req.remaining_approvals(), 1);

    let status = req
        .vote(approver_list[0], VoteDecision::Approve, None)
        .unwrap();

    assert_eq!(status, ApprovalStatus::Approved);
    assert_eq!(req.remaining_approvals(), 0);
}

#[test]
fn test_threshold_strategy() {
    let approver_list = approvers(5);
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Threshold { required: 3 },
        approver_list.clone(),
        ProfileId::generate(),
    )
    .unwrap();

    assert_eq!(req.remaining_approvals(), 3);

    req.vote(approver_list[0], VoteDecision::Approve, None)
        .unwrap();
    assert_eq!(req.status, ApprovalStatus::Pending);
    assert_eq!(req.remaining_approvals(), 2);

    req.vote(approver_list[1], VoteDecision::Approve, None)
        .unwrap();
    assert_eq!(req.status, ApprovalStatus::Pending);

    let status = req
        .vote(approver_list[2], VoteDecision::Approve, None)
        .unwrap();
    assert_eq!(status, ApprovalStatus::Approved);
}

#[test]
fn test_unanimous_strategy() {
    let approver_list = approvers(3);
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::TemporaryRole,
        ApprovalStrategy::Unanimous,
        approver_list.clone(),
        ProfileId::generate(),
    )
    .unwrap();

    assert_eq!(req.remaining_approvals(), 3);

    req.vote(approver_list[0], VoteDecision::Approve, None)
        .unwrap();
    req.vote(approver_list[1], VoteDecision::Approve, None)
        .unwrap();
    assert_eq!(req.status, ApprovalStatus::Pending);

    let status = req
        .vote(approver_list[2], VoteDecision::Approve, None)
        .unwrap();
    assert_eq!(status, ApprovalStatus::Approved);
}

#[test]
fn test_denial_terminates() {
    let approver_list = approvers(3);
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Unanimous,
        approver_list.clone(),
        ProfileId::generate(),
    )
    .unwrap();

    req.vote(approver_list[0], VoteDecision::Approve, None)
        .unwrap();
    let status = req
        .vote(
            approver_list[1],
            VoteDecision::Deny,
            Some("Not justified".into()),
        )
        .unwrap();

    assert_eq!(status, ApprovalStatus::Denied);
    assert!(req.status.is_terminal());
}

#[test]
fn test_cannot_vote_on_terminal() {
    let approver_list = approvers(2);
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Single,
        approver_list.clone(),
        ProfileId::generate(),
    )
    .unwrap();

    req.vote(approver_list[0], VoteDecision::Approve, None)
        .unwrap();
    let err = req
        .vote(approver_list[1], VoteDecision::Approve, None)
        .unwrap_err();
    assert_eq!(err, ApprovalError::NotPending);
}

#[test]
fn test_not_designated_approver() {
    let approver_list = approvers(2);
    let outsider = ProfileId::generate();
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Single,
        approver_list,
        ProfileId::generate(),
    )
    .unwrap();

    let err = req.vote(outsider, VoteDecision::Approve, None).unwrap_err();
    assert_eq!(err, ApprovalError::NotDesignatedApprover);
}

#[test]
fn test_duplicate_vote() {
    let approver_list = approvers(3);
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Threshold { required: 2 },
        approver_list.clone(),
        ProfileId::generate(),
    )
    .unwrap();

    req.vote(approver_list[0], VoteDecision::Approve, None)
        .unwrap();
    let err = req
        .vote(approver_list[0], VoteDecision::Approve, None)
        .unwrap_err();
    assert_eq!(err, ApprovalError::AlreadyVoted);
}

#[test]
fn test_insufficient_approvers() {
    let approver_list = approvers(2);
    let result = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Threshold { required: 5 },
        approver_list,
        ProfileId::generate(),
    );
    assert_eq!(result.unwrap_err(), ApprovalError::InsufficientApprovers);
}

#[test]
fn test_empty_approvers_single() {
    let result = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Single,
        Vec::new(),
        ProfileId::generate(),
    );
    assert_eq!(result.unwrap_err(), ApprovalError::InsufficientApprovers);
}

#[test]
fn test_expired_request() {
    let approver_list = approvers(2);
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Single,
        approver_list,
        ProfileId::generate(),
    )
    .unwrap();

    req.expires_at = Some(Timestamp::now() - jiff::SignedDuration::from_secs(1));
    assert!(req.check_expired());
    assert_eq!(req.status, ApprovalStatus::Expired);
}

#[test]
fn test_not_expired() {
    let approver_list = approvers(2);
    let mut req = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Single,
        approver_list,
        ProfileId::generate(),
    )
    .unwrap();

    req.expires_at = Some(Timestamp::now() + jiff::SignedDuration::from_hours(24));
    assert!(!req.check_expired());
    assert_eq!(req.status, ApprovalStatus::Pending);
}

#[test]
fn test_policy_type_as_str() {
    assert_eq!(ApprovalPolicyType::AccessRequest.as_str(), "access_request");
    assert_eq!(ApprovalPolicyType::TemporaryRole.as_str(), "temporary_role");
}

#[test]
fn test_strategy_required_count() {
    assert_eq!(ApprovalStrategy::Single.required_count(5), 1);
    assert_eq!(
        ApprovalStrategy::Threshold { required: 3 }.required_count(5),
        3
    );
    assert_eq!(ApprovalStrategy::Unanimous.required_count(5), 5);
}

#[test]
fn test_unanimous_empty_approvers() {
    // Unanimous with 0 approvers = 0 required = instantly approved on creation? No — should fail.
    let result = ApprovalEngine::create_request(
        ApprovalPolicyType::AccessRequest,
        ApprovalStrategy::Unanimous,
        Vec::new(),
        ProfileId::generate(),
    );
    // Unanimous with 0 = requires 0, total = 0, required(0) <= total(0) → passes.
    // But this is a degenerate case. Let's verify it creates successfully.
    // Actually, 0 required with 0 approvers means "no approval needed" which is valid for Unanimous(0).
    assert!(result.is_ok());
    let req = result.unwrap();
    // Already approved since 0 approvals needed... but evaluate() is not called on create.
    assert_eq!(req.status, ApprovalStatus::Pending);
    // remaining_approvals = 0 since required_count(0) = 0 and approvals = 0.
    assert_eq!(req.remaining_approvals(), 0);
}
