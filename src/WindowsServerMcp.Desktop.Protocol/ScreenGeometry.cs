namespace WindowsServerMcp.Desktop.Protocol;

/// <summary>
/// How a screenshot maps onto the virtual screen: the agent shrinks the whole virtual screen (which
/// can start at negative coordinates with several monitors) by <see cref="Scale"/>, and turns click
/// coordinates given in screenshot pixels back into screen pixels.
/// </summary>
public sealed record ScreenGeometry(int ScreenLeft, int ScreenTop, int ScreenWidth, int ScreenHeight, int ImageWidth, int ImageHeight, double Scale)
{
    /// <summary>Fits a virtual screen into at most <paramref name="maxWidth"/> pixels wide (never enlarging).</summary>
    public static ScreenGeometry Fit(int screenLeft, int screenTop, int screenWidth, int screenHeight, int maxWidth)
    {
        if (screenWidth <= 0 || screenHeight <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(screenWidth), "The screen has no size (is the session locked or disconnected?).");
        }

        maxWidth = Math.Clamp(maxWidth, 320, 7680);
        var scale = Math.Max(1.0, (double)screenWidth / maxWidth);
        var imageWidth = Math.Max(1, (int)Math.Round(screenWidth / scale));
        var imageHeight = Math.Max(1, (int)Math.Round(screenHeight / scale));
        return new ScreenGeometry(screenLeft, screenTop, screenWidth, screenHeight, imageWidth, imageHeight, scale);
    }

    /// <summary>Screen pixel for a point in the screenshot, clamped to the screen.</summary>
    public (int X, int Y) ToScreen(int imageX, int imageY)
    {
        if (imageX < 0 || imageY < 0 || imageX >= ImageWidth || imageY >= ImageHeight)
        {
            throw new ArgumentOutOfRangeException(nameof(imageX), $"({imageX}, {imageY}) is outside the {ImageWidth}x{ImageHeight} screenshot.");
        }

        var x = ScreenLeft + (int)Math.Floor((imageX + 0.5) * Scale); // the screen pixel under the image pixel's centre
        var y = ScreenTop + (int)Math.Floor((imageY + 0.5) * Scale);
        return (Math.Clamp(x, ScreenLeft, ScreenLeft + ScreenWidth - 1), Math.Clamp(y, ScreenTop, ScreenTop + ScreenHeight - 1));
    }
}
