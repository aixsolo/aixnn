//! Display-independent geometry policy; coordinates are physical, sizes logical.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Bounds {
    pub x: i32,
    pub y: i32,
    pub width: f64,
    pub height: f64,
    pub scale: f64,
}

impl Bounds {
    pub fn valid(self) -> bool {
        self.width.is_finite()
            && self.width > 0.0
            && self.height.is_finite()
            && self.height > 0.0
            && self.scale.is_finite()
            && (0.1..=10.0).contains(&self.scale)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct WorkArea {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale: f64,
}

impl WorkArea {
    pub fn valid(self) -> bool {
        self.width > 0 && self.height > 0 && self.scale.is_finite() && self.scale > 0.0
    }
    pub fn minimum(self) -> (f64, f64) {
        (
            380.0_f64.min(self.width as f64 / self.scale),
            480.0_f64.min(self.height as f64 / self.scale),
        )
    }
}

/// Retain the selected display by overlap, including monitors left of the primary.
/// If it was unplugged, use the primary display and bring the whole window on screen.
pub(super) fn resolve(
    saved: Option<Bounds>,
    areas: &[WorkArea],
    primary: usize,
) -> Option<(Bounds, usize)> {
    let saved = saved.filter(|bounds| bounds.valid());
    let fallback = areas
        .get(primary)
        .filter(|area| area.valid())
        .map(|_| primary)
        .or_else(|| areas.iter().position(|area| area.valid()))?;
    let selected = saved
        .and_then(|bounds| {
            areas
                .iter()
                .enumerate()
                .filter(|(_, area)| area.valid())
                .map(|(index, area)| {
                    let left = (bounds.x as f64).max(area.x as f64);
                    let top = (bounds.y as f64).max(area.y as f64);
                    let right = (bounds.x as f64 + bounds.width * bounds.scale)
                        .min(area.x as f64 + area.width as f64);
                    let bottom = (bounds.y as f64 + bounds.height * bounds.scale)
                        .min(area.y as f64 + area.height as f64);
                    (index, (right - left).max(0.0) * (bottom - top).max(0.0))
                })
                .filter(|(_, overlap)| *overlap > 0.0)
                .max_by(|a, b| a.1.total_cmp(&b.1))
                .map(|(index, _)| index)
        })
        .unwrap_or(fallback);
    let area = areas[selected];
    let (minimum_width, minimum_height) = area.minimum();
    let width = saved
        .map_or(520.0, |bounds| bounds.width)
        .clamp(minimum_width, area.width as f64 / area.scale);
    let height = saved
        .map_or(820.0, |bounds| bounds.height)
        .clamp(minimum_height, area.height as f64 / area.scale);
    let max_x = area.x as f64 + (area.width as f64 - width * area.scale).max(0.0);
    let max_y = area.y as f64 + (area.height as f64 - height * area.scale).max(0.0);
    let x = saved
        .map_or((area.x as f64 + max_x) / 2.0, |bounds| bounds.x as f64)
        .clamp(area.x as f64, max_x)
        .round() as i32;
    let y = saved
        .map_or((area.y as f64 + max_y) / 2.0, |bounds| bounds.y as f64)
        .clamp(area.y as f64, max_y)
        .round() as i32;
    Some((
        Bounds {
            x,
            y,
            width,
            height,
            scale: area.scale,
        },
        selected,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    const MAIN: WorkArea = WorkArea {
        x: 0,
        y: 30,
        width: 1920,
        height: 1050,
        scale: 1.0,
    };
    fn saved(x: i32, y: i32, width: f64, height: f64, scale: f64) -> Bounds {
        Bounds {
            x,
            y,
            width,
            height,
            scale,
        }
    }
    #[test]
    fn initial_window_stays_compact_on_large_displays() {
        let (bounds, _) = resolve(None, &[MAIN], 0).unwrap();
        assert_eq!(bounds, saved(700, 145, 520.0, 820.0, 1.0));
    }
    #[test]
    fn user_size_and_position_survive_without_recentering() {
        let bounds = saved(80, 90, 720.0, 680.0, 1.0);
        assert_eq!(resolve(Some(bounds), &[MAIN], 0).unwrap().0, bounds);
    }
    #[test]
    fn secondary_monitor_with_negative_origin_is_preserved() {
        let left = WorkArea {
            x: -2560,
            y: -200,
            width: 2560,
            height: 1440,
            scale: 1.5,
        };
        let bounds = saved(-2300, -100, 600.0, 700.0, 1.5);
        assert_eq!(
            resolve(Some(bounds), &[MAIN, left], 0).unwrap(),
            (bounds, 1)
        );
    }
    #[test]
    fn unplugged_monitor_and_smaller_display_recover_visible_bounds() {
        let small = WorkArea {
            width: 800,
            height: 600,
            ..MAIN
        };
        let (bounds, _) =
            resolve(Some(saved(2800, 900, 1400.0, 1000.0, 1.0)), &[small], 0).unwrap();
        assert_eq!(bounds, saved(0, 30, 800.0, 600.0, 1.0));
    }
    #[test]
    fn dpi_change_preserves_logical_width_and_clamps_physical_position() {
        let hidpi = WorkArea {
            width: 1920,
            height: 2160,
            scale: 2.0,
            ..MAIN
        };
        let (bounds, _) = resolve(Some(saved(1600, 1500, 700.0, 700.0, 1.0)), &[hidpi], 0).unwrap();
        assert_eq!(bounds, saved(520, 790, 700.0, 700.0, 2.0));
    }
    #[test]
    fn invalid_preferences_and_tiny_displays_are_safe() {
        let tiny = WorkArea {
            width: 300,
            height: 240,
            ..MAIN
        };
        let (bounds, _) =
            resolve(Some(saved(1, 1, f64::NAN, f64::INFINITY, 0.0)), &[tiny], 0).unwrap();
        assert_eq!(bounds, saved(0, 30, 300.0, 240.0, 1.0));
        assert!(resolve(None, &[], 0).is_none());
        assert!(resolve(None, &[WorkArea { width: 0, ..MAIN }], 0).is_none());
    }
}
