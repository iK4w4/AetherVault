//! Interface zoom: 80–150 %, one native scale factor.

pub const ZOOM_MIN: f64 = 0.8;
pub const ZOOM_MAX: f64 = 1.5;
/// Fresh installs start at 125 %; a saved choice always wins.
pub const ZOOM_DEFAULT: f64 = 1.25;

pub fn clamp_zoom(z: f64) -> f64 {
    if !z.is_finite() {
        return ZOOM_DEFAULT;
    }
    z.clamp(ZOOM_MIN, ZOOM_MAX)
}

#[cfg(test)]
mod tests {
    //! Ported from zoom.test.ts (the clampZoom cases).
    use super::*;

    #[test]
    fn passes_in_range_values_through() {
        assert_eq!(clamp_zoom(1.0), 1.0);
        assert_eq!(clamp_zoom(1.25), 1.25);
        assert_eq!(clamp_zoom(ZOOM_MIN), ZOOM_MIN);
        assert_eq!(clamp_zoom(ZOOM_MAX), ZOOM_MAX);
    }

    #[test]
    fn clamps_out_of_range_values_to_the_bounds() {
        assert_eq!(clamp_zoom(0.1), ZOOM_MIN);
        assert_eq!(clamp_zoom(3.0), ZOOM_MAX);
    }

    #[test]
    fn falls_back_to_the_default_for_non_finite_input() {
        assert_eq!(clamp_zoom(f64::NAN), ZOOM_DEFAULT);
        assert_eq!(clamp_zoom(f64::INFINITY), ZOOM_DEFAULT);
        assert_eq!(clamp_zoom(f64::NEG_INFINITY), ZOOM_DEFAULT);
    }
}
