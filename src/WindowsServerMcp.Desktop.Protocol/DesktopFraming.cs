using System.Buffers;
using System.Text.Json;

namespace WindowsServerMcp.Desktop.Protocol;

/// <summary>Newline-delimited JSON over a stream, with a size cap so a peer cannot exhaust memory.</summary>
public sealed class DesktopFraming
{
    private const byte NewLine = (byte)'\n';

    private readonly Stream _stream;
    private readonly int _maxMessageBytes;
    private byte[] _buffer = new byte[64 * 1024];
    private int _start;
    private int _end;

    public DesktopFraming(Stream stream, int maxMessageBytes = DesktopPipe.MaxMessageBytes)
    {
        _stream = stream;
        _maxMessageBytes = maxMessageBytes;
    }

    public async Task WriteAsync<T>(T message, CancellationToken cancellationToken)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(message, DesktopJson.Options);
        if (bytes.Length > _maxMessageBytes)
        {
            throw new InvalidDataException($"Message of {bytes.Length} bytes exceeds the {_maxMessageBytes}-byte limit.");
        }

        var framed = ArrayPool<byte>.Shared.Rent(bytes.Length + 1);
        try
        {
            bytes.CopyTo(framed, 0);
            framed[bytes.Length] = NewLine;
            await _stream.WriteAsync(framed.AsMemory(0, bytes.Length + 1), cancellationToken);
            await _stream.FlushAsync(cancellationToken);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(framed);
        }
    }

    /// <summary>The next message, or null when the peer closed the stream cleanly between messages.</summary>
    public async Task<T?> ReadAsync<T>(CancellationToken cancellationToken)
        where T : class
    {
        while (true)
        {
            var newline = Array.IndexOf(_buffer, NewLine, _start, _end - _start);
            if (newline >= 0)
            {
                var line = _buffer.AsMemory(_start, newline - _start);
                _start = newline + 1;
                if (line.Length == 0)
                {
                    continue; // tolerate blank lines
                }

                try
                {
                    return JsonSerializer.Deserialize<T>(line.Span, DesktopJson.Options)
                        ?? throw new InvalidDataException("Empty message.");
                }
                catch (JsonException ex)
                {
                    throw new InvalidDataException($"Malformed message: {ex.Message}", ex);
                }
            }

            if (_end - _start >= _maxMessageBytes)
            {
                throw new InvalidDataException($"Message exceeds the {_maxMessageBytes}-byte limit.");
            }

            Compact();
            var read = await _stream.ReadAsync(_buffer.AsMemory(_end), cancellationToken);
            if (read == 0)
            {
                if (_end > _start)
                {
                    throw new EndOfStreamException("The connection closed in the middle of a message.");
                }

                return null;
            }

            _end += read;
        }
    }

    private void Compact()
    {
        if (_start > 0)
        {
            Buffer.BlockCopy(_buffer, _start, _buffer, 0, _end - _start);
            _end -= _start;
            _start = 0;
        }

        if (_end == _buffer.Length)
        {
            Array.Resize(ref _buffer, Math.Min(_buffer.Length * 2, _maxMessageBytes + 1));
        }
    }
}
