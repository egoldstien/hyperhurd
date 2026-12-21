//! Row `sb.dbt.timestamps` (UEFI 2.11 32.5.1): the caller says whether a timestamp verified and whether `dbt`
//! authorised its authority; sbkit reads only that answer and the time.

use sbkit::model::Time;
use sbkit::revocation::{ForbidReason, TimestampFacts, TimestampOutcome, timestamp_rule};
use sbkit::seam::TimestampEvidence;

const REVOKED: Time = Time {
    year: 2024,
    month: 6,
    day: 15,
    hour: 0,
    minute: 0,
    second: 0,
};

fn evidence() -> TimestampEvidence {
    TimestampEvidence {
        year: 2023,
        month: 2,
        day: 3,
        hour: 4,
        minute: 5,
        second: 6,
        tsa_chain: vec![b"tsa".to_vec()],
    }
}

#[test]
fn unverified_timestamp_is_not_used() {
    let e = evidence();
    let cases = [
        // No verified timestamp, whatever the databases are said to hold.
        (
            TimestampFacts::from_evidence(true, None, true, false),
            ForbidReason::NoTimestamp,
        ),
        // Verified by the token's own signature but not authorised by dbt.
        (
            TimestampFacts::from_evidence(true, Some(&e), false, false),
            ForbidReason::NotAuthorizedByDbt,
        ),
        // Authorised by dbt but forbidden by dbx.
        (
            TimestampFacts::from_evidence(true, Some(&e), true, true),
            ForbidReason::ForbiddenByDbx,
        ),
    ];
    for (facts, why) in cases {
        assert_eq!(
            timestamp_rule(REVOKED, &facts),
            TimestampOutcome::Forbidden(why),
            "{facts:?}"
        );
    }
}

#[test]
fn timestamp_authorised_by_dbt_is_used() {
    let facts = TimestampFacts::from_evidence(true, Some(&evidence()), true, false);
    let time = Time {
        year: 2023,
        month: 2,
        day: 3,
        hour: 4,
        minute: 5,
        second: 6,
    };
    assert_eq!(
        timestamp_rule(REVOKED, &facts),
        TimestampOutcome::Rescued { time }
    );
}
