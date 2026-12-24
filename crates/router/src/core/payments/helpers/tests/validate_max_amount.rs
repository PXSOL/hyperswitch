use api_models::payments::Amount;
use common_utils::types::MinorUnit;

use super::super::validate_max_amount;
use crate::consts::MAX_ALLOWED_AMOUNT;

fn is_accepted(minor_units: i64) -> bool {
    validate_max_amount(Amount::from(MinorUnit::new(minor_units))).is_ok()
}

#[test]
fn accepts_amounts_that_are_ordinary_in_low_value_currencies() {
    // COP 12,298,219.00: a nine-night hotel stay
    assert!(is_accepted(1_229_821_900));
}

#[test]
fn accepts_zero_and_the_maximum_itself() {
    assert!(is_accepted(0));
    assert!(is_accepted(MAX_ALLOWED_AMOUNT));
}

#[test]
fn rejects_amounts_above_the_maximum_and_states_it() {
    let error = validate_max_amount(Amount::from(MinorUnit::new(MAX_ALLOWED_AMOUNT + 1)))
        .expect_err("an amount above the maximum must be rejected");

    assert!(error.to_string().contains(&format!(
        "amount should not be more than {MAX_ALLOWED_AMOUNT}"
    )));
}
