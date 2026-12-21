# Validity arithmetic

berkit parses the two text forms of RFC 5280 §4.1.2.5.1 and §4.1.2.5.2 (read) and offers `Fields::is_calendar_date`; this
crate refuses a day that does not exist (`NotACalendarDate`) and converts to Unix seconds with the proleptic-Gregorian
day count (the days-from-civil method, March-based years, 400-year eras of 146,097 days): `days_from_civil` and its inverse
`civil_from_days`. Tests: expected values from Python `calendar.timegm`; the pair is checked over every day of years 1 to 9999
(consecutive days differ by one; the count equals 365 x 9999 + 2424). A UTCTime year of 50 to 99 is 19YY (berkit's pivot,
RFC 5280 §4.1.2.5.1 read), so UTCTime instants run 1950 to 2049.

`Time::uses_profile_alternative` is the RFC 5280 §4.1.2.5 paragraph 2 rule as a query. `Validity::contains` is inclusive at
both ends (paragraph 3). A leap second is not representable (berkit refuses second 60).
