namespace WindowsServerMcp.Tools.Windows.Services;

/// <summary>
/// Parses the <c>FailureActions</c> registry value (a serialized SERVICE_FAILURE_ACTIONS):
/// reset period, two string placeholders, the action count, an array placeholder, then
/// <c>{type, delayMs}</c> pairs.
/// </summary>
internal static class RecoveryParser
{
    private const int HeaderBytes = 20;

    public static RecoveryOptions? Parse(byte[]? blob)
    {
        if (blob is null || blob.Length < HeaderBytes)
        {
            return null;
        }

        var resetSeconds = BitConverter.ToInt32(blob, 0);
        var count = BitConverter.ToInt32(blob, 12);
        if (count < 0 || HeaderBytes + (count * 8) > blob.Length)
        {
            return null;
        }

        var actions = new List<RecoveryAction>(count);
        for (var i = 0; i < count; i++)
        {
            var offset = HeaderBytes + (i * 8);
            var type = BitConverter.ToInt32(blob, offset);
            var delayMs = BitConverter.ToInt32(blob, offset + 4);
            actions.Add(new RecoveryAction(
                type switch
                {
                    0 => "none",
                    1 => "restart service",
                    2 => "reboot computer",
                    3 => "run command",
                    _ => $"unknown ({type})",
                },
                delayMs / 1000));
        }

        return new RecoveryOptions(resetSeconds, actions);
    }
}
