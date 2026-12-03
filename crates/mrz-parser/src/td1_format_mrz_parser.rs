use chrono::NaiveDate;

use super::country_patterns::get_country_pattern;
use super::exceptions::MRZError;
use super::field_parser::MRZFieldParser;
use super::field_recognition_defects_fixer::MRZFieldRecognitionDefectsFixer;
use super::result::MRZResult;
use crate::get_check_digit;

/// TD1 MRZ format parser (3 lines, 30 characters each).
///
/// Provides:
/// - `is_valid_input(lines: &[String]) -> bool`
/// - `parse(lines: &[String]) -> Result<MRZResult, MRZError>`
pub struct TD1FormatMRZParser;

impl TD1FormatMRZParser {
    const LINES_LENGTH: usize = 30;
    const LINES_COUNT: usize = 3;

    /// Validate whether the provided lines match TD1 basic shape.
    pub fn is_valid_input(input: &[String]) -> bool {
        input.len() == Self::LINES_COUNT && input.iter().all(|s| s.len() == Self::LINES_LENGTH)
    }

    /// Parse TD1 MRZ lines into an MRZResult.
    pub fn parse(input: &[String]) -> Result<MRZResult, MRZError> {
        if !Self::is_valid_input(input) {
            return Err(MRZError::invalid_mrz_input());
        }

        let first_line = &input[0];
        let second_line = &input[1];
        let third_line = &input[2];

        // Extract raw segments by fixed positions (MRZ is ASCII; byte indices are safe).
        let document_type_raw = &first_line[0..2];
        let country_code_raw = &first_line[2..5];

        // Variables to be filled below
        let document_number_raw: String;
        let document_number_check_digit_raw: String;
        let optional_data_raw: String;
        let is_long_document_number: bool;

        // Try to use country-specific pattern when available
        if let Some(country_pattern) = get_country_pattern(first_line) {
            // slice the substring where the country-specific document number may start
            let start_idx = country_pattern.document_number_start_index;
            // safe because we validated length earlier and start_idx < length
            let substring = &first_line[start_idx..];
            if let Some(caps) = country_pattern.document_number_pattern.captures(substring) {
                // group 1 is the document number
                if let Some(m1) = caps.get(1) {
                    let matched = m1.as_str();
                    // byte index just past the match in the full first_line
                    let match_end = start_idx + caps.get(0).unwrap().end();
                    // A greedy variable-length pattern (e.g. `[0-9]{8,9}`) can
                    // swallow the document-number check digit. Choose the split
                    // whose check digit actually validates: try the full match
                    // first, then one character shorter (the last matched char
                    // becoming the check digit).
                    let validates =
                        |doc: &str, cd: &str| cd.parse::<u8>().ok() == Some(get_check_digit(doc));
                    let full_cd = (match_end < Self::LINES_LENGTH)
                        .then(|| &first_line[match_end..match_end + 1]);
                    if let Some(cd) = full_cd.filter(|cd| validates(matched, cd)) {
                        document_number_raw = matched.to_string();
                        document_number_check_digit_raw = cd.to_string();
                        optional_data_raw =
                            first_line[match_end + 1..Self::LINES_LENGTH].to_string();
                    } else if matched.len() >= 2
                        && validates(&matched[..matched.len() - 1], &matched[matched.len() - 1..])
                    {
                        // shorter document number; the last matched char is the check digit
                        document_number_raw = matched[..matched.len() - 1].to_string();
                        document_number_check_digit_raw = matched[matched.len() - 1..].to_string();
                        optional_data_raw = first_line[match_end..Self::LINES_LENGTH].to_string();
                    } else if let Some(cd) = full_cd {
                        // Neither split validates; keep the greedy split so the
                        // downstream check-digit validation reports the error.
                        document_number_raw = matched.to_string();
                        document_number_check_digit_raw = cd.to_string();
                        optional_data_raw =
                            first_line[match_end + 1..Self::LINES_LENGTH].to_string();
                    } else {
                        return Err(MRZError::invalid_document_number());
                    }
                    is_long_document_number = document_number_raw.len() > 9;
                } else {
                    return Err(MRZError::invalid_document_number());
                }
            } else {
                return Err(MRZError::invalid_document_number());
            }
        } else {
            // Default handling for unknown country patterns
            // If position 14 is '<' then document number is long and split across different indexes
            if &first_line[14..15] == "<" {
                // The remaining characters of the document number and its check
                // digit start at position 16 and end before the next filler. The
                // check digit can be in position 29 at the latest (ICAO 9303-5
                // §4.2.4), so look at positions 16-29.
                let tmp_string = first_line[15..29]
                    .split('<')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                // last char of tmp_string is the check digit
                if tmp_string.is_empty() {
                    return Err(MRZError::invalid_document_number());
                }
                document_number_check_digit_raw = tmp_string[tmp_string.len() - 1..].to_string();
                // document number is substring(5,14) + tmp_string.substring(0, len-1)
                let part1 = &first_line[5..14];
                let part2 = &tmp_string[0..tmp_string.len() - 1];
                document_number_raw = format!("{}{}", part1, part2);
                optional_data_raw = first_line[15 + tmp_string.len()..30].to_string();
                is_long_document_number = true;
            } else {
                document_number_raw = first_line[5..14].to_string();
                document_number_check_digit_raw = first_line[14..15].to_string();
                optional_data_raw = first_line[15..30].to_string();
                is_long_document_number = false;
            }
        }

        // second line fields
        let birth_date_raw = &second_line[0..6];
        let birth_date_check_digit_raw = &second_line[6..7];
        let sex_raw = &second_line[7..8];
        let expiry_date_raw = &second_line[8..14];
        let expiry_date_check_digit_raw = &second_line[14..15];
        let nationality_raw = &second_line[15..18];
        let optional_data2_raw = &second_line[18..29];
        let final_check_digit_raw = &second_line[29..30];

        // Fix recognition defects
        let document_type_fixed =
            MRZFieldRecognitionDefectsFixer::fix_document_type(document_type_raw);
        let country_code_fixed =
            MRZFieldRecognitionDefectsFixer::fix_country_code(country_code_raw);
        let document_number_fixed = document_number_raw.clone();
        let document_number_check_digit_fixed =
            MRZFieldRecognitionDefectsFixer::fix_check_digit(&document_number_check_digit_raw);
        let optional_data_fixed = optional_data_raw.clone();
        let birth_date_fixed = MRZFieldRecognitionDefectsFixer::fix_date(birth_date_raw);
        let birth_date_check_digit_fixed =
            MRZFieldRecognitionDefectsFixer::fix_check_digit(birth_date_check_digit_raw);
        let sex_fixed = MRZFieldRecognitionDefectsFixer::fix_sex(sex_raw);
        let expiry_date_fixed = MRZFieldRecognitionDefectsFixer::fix_date(expiry_date_raw);
        let expiry_date_check_digit_fixed =
            MRZFieldRecognitionDefectsFixer::fix_check_digit(expiry_date_check_digit_raw);
        let nationality_fixed = MRZFieldRecognitionDefectsFixer::fix_nationality(nationality_raw);
        let optional_data2_fixed = optional_data2_raw.to_string();
        let final_check_digit_fixed =
            MRZFieldRecognitionDefectsFixer::fix_check_digit(final_check_digit_raw);

        // Validate document number check digit
        let doc_check_digit_parsed = document_number_check_digit_fixed.parse::<u8>().ok();
        let doc_calc = get_check_digit(&document_number_fixed);
        if doc_check_digit_parsed != Some(doc_calc) {
            return Err(MRZError::invalid_document_number());
        }

        // Validate birth date check digit
        let birth_check_digit_parsed = birth_date_check_digit_fixed.parse::<u8>().ok();
        let birth_calc = get_check_digit(&birth_date_fixed);
        if birth_check_digit_parsed != Some(birth_calc) {
            return Err(MRZError::invalid_birth_date());
        }

        // Validate expiry date check digit
        let expiry_check_digit_parsed = expiry_date_check_digit_fixed.parse::<u8>().ok();
        let expiry_calc = get_check_digit(&expiry_date_fixed);
        if expiry_check_digit_parsed != Some(expiry_calc) {
            return Err(MRZError::invalid_expiry_date());
        }

        // Build the documentNumberFixedForCheckString (insert '<' after 9 chars if long)
        let document_number_fixed_for_check_string = if is_long_document_number {
            let first9 = &document_number_fixed[0..9];
            let rest = &document_number_fixed[9..];
            format!("{}<{}", first9, rest)
        } else {
            document_number_fixed.clone()
        };

        // Composite (final) check string per ICAO 9303 Part 5 TD1: it spans the
        // upper line positions 6-30 (document number + its check digit +
        // optional data 1) and middle line positions 1-7, 9-15 and 19-29
        // (dates + their check digits, then optional data 2). The trailing
        // `optional_data2` segment must be included.
        let final_check_string_fixed = format!(
            "{}{}{}{}{}{}{}{}",
            document_number_fixed_for_check_string,
            document_number_check_digit_fixed,
            optional_data_fixed,
            birth_date_fixed,
            birth_date_check_digit_fixed,
            expiry_date_fixed,
            expiry_date_check_digit_fixed,
            optional_data2_fixed
        );

        let final_check_digit_parsed = final_check_digit_fixed.parse::<u8>().ok();
        let final_calc = get_check_digit(&final_check_string_fixed) as u8;
        if final_check_digit_parsed != Some(final_calc) {
            return Err(MRZError::invalid_mrz_value());
        }

        // Parse to typed fields
        let document_type = MRZFieldParser::parse_document_type(&document_type_fixed);
        let country_code = MRZFieldParser::parse_country_code(&country_code_fixed);
        let document_number = MRZFieldParser::parse_document_number(&document_number_fixed);
        let optional_data = MRZFieldParser::parse_optional_data(&optional_data_fixed);

        // MRZFieldParser::parse_birth_date returns Result<NaiveDate, MRZError>
        let birth_date: NaiveDate = MRZFieldParser::parse_birth_date(&birth_date_fixed)?;
        let sex = MRZFieldParser::parse_sex(&sex_fixed);
        let expiry_date: NaiveDate = MRZFieldParser::parse_expiry_date(&expiry_date_fixed)?;
        let nationality = MRZFieldParser::parse_nationality(&nationality_fixed);
        let optional_data2 = MRZFieldParser::parse_optional_data(&optional_data2_fixed);
        let names = MRZFieldParser::parse_names(&third_line[0..30]);

        // names returns Vec<String> with surname and given names as earlier implemented
        let surnames = names.first().cloned().unwrap_or_default();
        let given_names = names.get(1).cloned().unwrap_or_default();

        Ok(MRZResult::new(
            document_type,
            country_code,
            surnames,
            given_names,
            document_number,
            nationality,
            birth_date,
            sex,
            expiry_date,
            optional_data,
            Some(optional_data2),
        ))
    }
}

/// Module-level free functions so `mrz_parser.rs` can call them uniformly
/// alongside the td2/td3 modules which expose free functions directly.
pub fn is_valid_input(input: &[String]) -> bool {
    TD1FormatMRZParser::is_valid_input(input)
}

pub fn parse(input: &[String]) -> Result<MRZResult, MRZError> {
    TD1FormatMRZParser::parse(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Datelike;

    #[test]
    fn validate_is_valid_input() {
        // ICAO 9303 TD1 specimen — all lines exactly 30 chars with valid check digits
        let lines = vec![
            "I<UTOD231458907<<<<<<<<<<<<<<<".to_string(),
            "7408122F1204159UTO<<<<<<<<<<<6".to_string(),
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<".to_string(),
        ];
        assert!(TD1FormatMRZParser::is_valid_input(&lines));
    }

    #[test]
    fn parse_sample_td1() {
        // ICAO 9303 TD1 specimen — 30 chars per line, all check digits valid
        // Line 1: doc type I<, country UTO, doc number D23145890, check 7, optional <<<...
        // Line 2: birth 740812, check 2, sex F, expiry 120415, check 9, nat UTO, opt2 <<<..., final 6
        // Line 3: names ERIKSSON<<ANNA<MARIA<<...
        let lines = vec![
            "I<UTOD231458907<<<<<<<<<<<<<<<".to_string(),
            "7408122F1204159UTO<<<<<<<<<<<6".to_string(),
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<".to_string(),
        ];

        let res = TD1FormatMRZParser::parse(&lines).expect("should parse");
        assert_eq!(res.document_type, "I");
        assert_eq!(res.country_code, "UTO");
        assert_eq!(res.surnames, "ERIKSSON");
        assert!(res.given_names.contains("ANNA"));
        // birth date: 740812 with milestone (current_year - 2000) => 74 > ~25 => 1974
        assert_eq!(res.birth_date.year(), 1974);
        assert_eq!(res.birth_date.month(), 8);
        assert_eq!(res.birth_date.day(), 12);
    }

    #[test]
    fn parse_long_document_number() {
        // 12-character document number: the 3 remaining characters and the
        // check digit (9) follow the filler at position 15.
        let lines = vec![
            "I<UTOD23145890<7349<<<<<<<<<<<".to_string(),
            "7408122F1204159UTO<<<<<<<<<<<6".to_string(),
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<".to_string(),
        ];
        let res = TD1FormatMRZParser::parse(&lines).expect("should parse");
        assert_eq!(res.document_number, "D23145890734");

        // Optional data after the filler that ends the document number must
        // not be taken for the check digit.
        let lines = vec![
            "I<UTOD23145890<7349<<<<<<<<<X<".to_string(),
            "7408122F1204159UTO<<<<<<<<<<<9".to_string(),
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<".to_string(),
        ];
        let res = TD1FormatMRZParser::parse(&lines).expect("should parse");
        assert_eq!(res.document_number, "D23145890734");
        assert_eq!(res.personal_number, "X");
    }

    #[test]
    fn parse_longest_document_number() {
        // ICAO 9303-5 §4.2.4: the last character of a long document number is
        // in positions 16-28, so its check digit can be in position 29. Here
        // the document number has 22 characters and the check digit (0) is
        // in position 29.
        let lines = vec![
            "I<UTOD23145890<12345678901230<".to_string(),
            "7408122F1204159UTO<<<<<<<<<<<8".to_string(),
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<".to_string(),
        ];
        let res = TD1FormatMRZParser::parse(&lines).expect("should parse");
        assert_eq!(res.document_number, "D231458901234567890123");
    }

    #[test]
    fn composite_check_digit_includes_optional_data2() {
        // optional_data2 (line 2, positions 19-29) is non-empty here, so the
        // composite check digit (9) only validates if that segment is folded in.
        let lines = vec![
            "I<UTOD231458907<<<<<<<<<<<<<<<".to_string(),
            "7408122F1204159UTOABC123456789".to_string(),
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<".to_string(),
        ];
        let res = TD1FormatMRZParser::parse(&lines).expect("composite must validate");
        assert_eq!(res.personal_number2.as_deref(), Some("ABC12345678"));

        // Corrupting optional_data2 must now break the composite check digit.
        let bad = vec![
            "I<UTOD231458907<<<<<<<<<<<<<<<".to_string(),
            "7408122F1204159UTOXBC123456789".to_string(),
            "ERIKSSON<<ANNA<MARIA<<<<<<<<<<".to_string(),
        ];
        assert!(TD1FormatMRZParser::parse(&bad).is_err());
    }
}
