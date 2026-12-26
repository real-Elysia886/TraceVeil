"""Scale initial/minimum window bounds without requiring Tk at package import."""


def fit_window(window, default: tuple[int, int], minimum: tuple[int, int]) -> None:
    """Keep the action rows reachable at high DPI without moving a user's desktop."""
    # Padding and scrollbars mostly have fixed pixel sizes. Text and the
    # themed controls grow with Tk point scaling. Leave room for system chrome.
    scale = max(1.0, window.winfo_fpixels('1i') / 96.0)
    factor = 1 + .58 * (scale - 1)
    available = max(1, window.winfo_screenwidth() - 36), max(1, window.winfo_screenheight() - 92)
    lower = tuple(min(space, round(base * factor)) for base, space in zip(minimum, available, strict=True))
    width, height = (min(space, max(low, round(base * (1 + .32 * (scale - 1)))))
                     for low, base, space in zip(lower, default, available, strict=True))
    window.minsize(*lower)
    window.geometry(f'{width}x{height}')
