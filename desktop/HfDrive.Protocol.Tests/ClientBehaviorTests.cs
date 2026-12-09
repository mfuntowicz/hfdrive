using System.Buffers.Binary;
using System.IO.Pipes;
using Xunit;

namespace HfDrive.Protocol.Tests;

/// <summary>Protocol behavior over isolated asynchronous Windows named pipes.</summary>
public sealed class ClientBehaviorTests
{
    private sealed class PipePair : IAsyncDisposable
    {
        private readonly CancellationTokenSource _deadline = new(TimeSpan.FromSeconds(10));
        private readonly NamedPipeClientStream _transport;
        internal NamedPipeServerStream Server { get; }
        internal NamedPipeProtocolClient Client { get; }

        private PipePair(TimeSpan? requestTimeout, TimeSpan? frameWriteTimeout)
        {
            string name = $"HFDrive.Protocol.Tests.{Guid.NewGuid():N}";
            Server = new NamedPipeServerStream(name, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            _transport = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            Client = new NamedPipeProtocolClient(new NamedPipeProtocolClientOptions
            {
                PipeName = name,
                RequireServerAuthentication = false,
                RequestTimeout = requestTimeout ?? TimeSpan.FromSeconds(5),
                FrameWriteTimeout = frameWriteTimeout ?? ProtocolConstants.FrameWriteTimeout,
                MaxPendingRequests = 2,
            });
        }

        internal static async Task<PipePair> CreateAsync(
            TimeSpan? requestTimeout = null, Func<Stream, Stream>? wrapTransport = null, TimeSpan? frameWriteTimeout = null)
        {
            var pair = new PipePair(requestTimeout, frameWriteTimeout);
            try
            {
                var accept = pair.Server.WaitForConnectionAsync(pair._deadline.Token);
                await pair._transport.ConnectAsync(pair._deadline.Token);
                await accept;
                await pair.Client.ConnectAsync(wrapTransport is null ? pair._transport : wrapTransport(pair._transport));
                return pair;
            }
            catch
            {
                await pair.DisposeAsync();
                throw;
            }
        }

        internal async Task<Envelope> ReadAsync()
        {
            var bytes = await FrameCodec.ReadFrameAsync(Server, _deadline.Token);
            return Envelope.Parse(bytes ?? throw new EndOfStreamException());
        }

        internal ValueTask SendAsync(Envelope envelope) =>
            FrameCodec.WriteFrameAsync(Server, envelope.ToCanonicalBytes(), _deadline.Token);

        internal async Task HelloAsync()
        {
            var pending = Client.HelloAsync();
            var request = await ReadAsync();
            Assert.Equal("hello", request.Method);
            await SendAsync(Envelope.Response(request.RequestId, "hello", new HelloResult
            {
                ProtocolMajor = 1,
                ProtocolMinor = 0,
                ProviderVersion = "0.1.0",
                SupportedFeatures = new[] { "get_status", "subscribe_status", "cancel_request" },
                SupportedMinProtocolMinor = 0,
            }));
            await pending;
        }

        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync();
            await _transport.DisposeAsync();
            await Server.DisposeAsync();
            _deadline.Dispose();
        }
    }

    [Fact]
    public async Task Hello_Must_Precede_Other_Commands()
    {
        await using var pair = await PipePair.CreateAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest()));
    }

    [Fact]
    public async Task RequireServerAuthentication_Demands_An_Authenticator_Before_Any_Byte()
    {
        await using var client = new NamedPipeProtocolClient(new NamedPipeProtocolClientOptions
        {
            PipeName = $"HFDrive.Tests.Missing.{Guid.NewGuid():N}",
            RequireServerAuthentication = true,
        });
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => client.ConnectAsync((IServerAuthenticator?)null));
    }

    [Fact]
    public async Task Requests_Correlate_By_RequestId_And_Result_Typed()
    {
        await using var pair = await PipePair.CreateAsync();
        await pair.HelloAsync();
        var first = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        var firstRequest = await pair.ReadAsync();
        var second = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        var secondRequest = await pair.ReadAsync();
        Assert.NotEqual(firstRequest.RequestId, secondRequest.RequestId);
        await pair.SendAsync(Envelope.Response(secondRequest.RequestId, "get_status",
            new GetStatusResult { EventSequence = 6, Account = AccountStatus.SignedOut }));
        await pair.SendAsync(Envelope.Response(firstRequest.RequestId, "get_status",
            new GetStatusResult { EventSequence = 5, Account = AccountStatus.SignedOut }));
        Assert.Equal(5ul, (await first).EventSequence);
        Assert.Equal(6ul, (await second).EventSequence);
    }

    [Fact]
    public async Task Bounded_Pending_Requests_Reject_Overflow_And_Fail_On_Peer_Close()
    {
        await using var pair = await PipePair.CreateAsync();
        await pair.HelloAsync();
        var first = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        var second = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        await pair.ReadAsync();
        await pair.ReadAsync();
        var overflow = await Assert.ThrowsAsync<ProtocolException>(
            () => pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest()));
        Assert.Equal(ProtocolErrorCode.Busy, overflow.Error.Code);
        await pair.Server.DisposeAsync();
        var failures = await Task.WhenAll(
            Assert.ThrowsAsync<ProtocolException>(() => first),
            Assert.ThrowsAsync<ProtocolException>(() => second));
        Assert.All(failures, failure => Assert.Equal(ProtocolErrorCode.Closed, failure.Error.Code));
    }

    [Fact]
    public async Task Wire_Error_Results_Throw_ProtocolException()
    {
        await using var pair = await PipePair.CreateAsync();
        await pair.HelloAsync();
        var pending = pair.Client.SendAsync(Commands.StartLogin, new StartLoginRequest
        {
            OperationId = Guid.NewGuid(),
            Flow = LoginFlow.Pkce,
            Purpose = LoginPurpose.Signin,
        });
        var request = await pair.ReadAsync();
        await pair.SendAsync(Envelope.ResponseError(request.RequestId, "start_login",
            new ProtocolError
            {
                Code = ProtocolErrorCode.OAuthClientNotConfigured,
                Message = "client id is not configured",
            }));
        var failure = await Assert.ThrowsAsync<ProtocolException>(() => pending);
        Assert.Equal(ProtocolErrorCode.OAuthClientNotConfigured, failure.Error.Code);
    }

    [Fact]
    public async Task Event_Stream_Delivers_Ordered_Events_And_Resubscribes_On_Gap()
    {
        await using var pair = await PipePair.CreateAsync();
        await pair.HelloAsync();
        var subscribe = pair.Client.SendAsync(Commands.SubscribeStatus, new SubscribeStatusRequest());
        var request = await pair.ReadAsync();
        await pair.SendAsync(Envelope.Response(request.RequestId, "subscribe_status",
            new SubscribeStatusResult
            {
                Subscribed = true,
                Snapshot = new StatusSnapshot { Sequence = 1, Account = AccountStatus.SignedOut, Connections = Array.Empty<ConnectionStatus>() },
            }));
        await subscribe;

        ValueTask SendEventAsync(ulong sequence) =>
            pair.SendAsync(Envelope.Event(Guid.NewGuid(), "status_changed", new StatusChangedEvent
            {
                Sequence = sequence,
                Snapshot = false,
                Account = AccountStatus.SignedOut,
                Changes = Array.Empty<ConnectionStatus>(),
                RemovedConnectionIds = Array.Empty<Guid>(),
            }));

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using var events = pair.Client.ReadEventsAsync(deadline.Token).GetAsyncEnumerator();
        var firstPending = events.MoveNextAsync().AsTask();
        await SendEventAsync(2);
        Assert.True(await firstPending);
        var first = Assert.IsType<StatusChangedProtocolEvent>(events.Current);
        Assert.False(first.Data.Snapshot);
        Assert.Equal(2ul, first.Sequence);

        var nextPending = events.MoveNextAsync().AsTask();
        await SendEventAsync(4);
        var resubscribe = await pair.ReadAsync();
        Assert.Equal("subscribe_status", resubscribe.Method);
        await pair.SendAsync(Envelope.Response(resubscribe.RequestId, "subscribe_status",
            new SubscribeStatusResult
            {
                Subscribed = true,
                Snapshot = new StatusSnapshot { Sequence = 4, Account = AccountStatus.SignedOut, Connections = Array.Empty<ConnectionStatus>() },
            }));
        Assert.True(await nextPending);
        var snapshot = Assert.IsType<StatusChangedProtocolEvent>(events.Current);
        Assert.True(snapshot.Data.Snapshot);
        Assert.Equal(4ul, snapshot.Sequence);
    }

    [Fact]
    public async Task Cancellation_Stops_The_Request_And_Notifies_Its_Exact_Id()
    {
        await using var pair = await PipePair.CreateAsync();
        await pair.HelloAsync();
        using var cancellation = new CancellationTokenSource();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest(), cancellation.Token);
        var request = await pair.ReadAsync();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        var cancel = await pair.ReadAsync();
        Assert.Equal("cancel_request", cancel.Method);
        Assert.Equal(request.RequestId, cancel.GetRequestBody<CancelRequestRequest>().TargetRequestId);
    }

    [Fact]
    public async Task Cancellation_Mid_Frame_Lets_The_Admitted_Frame_Finish()
    {
        await using var pair = await PipePair.CreateAsync();
        await pair.HelloAsync();
        using var cancellation = new CancellationTokenSource();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        // A frame far larger than the pipe buffer: while the server holds its
        // read side, the header is on the wire but the payload is still being
        // written — the cancellation lands mid-frame.
        var pending = pair.Client.SendAsync(Commands.ListActivity, new ListActivityRequest
        {
            ConnectionId = Guid.NewGuid(),
            Cursor = new string('c', 600 * 1024),
            Limit = 1,
        }, cancellation.Token);

        var header = new byte[ProtocolConstants.HeaderLength];
        await ReadExactlyAsync(pair.Server, header, deadline.Token);
        cancellation.Cancel();

        // The admitted frame finishes under the transport's own token: the
        // body follows the header intact and decodes to the exact request,
        // so the shared connection stays framed for every other request.
        int length = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(header));
        var body = new byte[length];
        await ReadExactlyAsync(pair.Server, body, deadline.Token);
        Envelope request = Envelope.Parse(body);
        Assert.Equal("list_activity", request.Method);
        Assert.Equal(600 * 1024, request.GetRequestBody<ListActivityRequest>().Cursor!.Length);

        // The caller's cancellation is still honored while awaiting the reply.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);

        // And the connection was never closed: the very next frame is the
        // well-formed cancel notification for the exact request id.
        Envelope cancel = await pair.ReadAsync();
        Assert.Equal("cancel_request", cancel.Method);
        Assert.Equal(request.RequestId, cancel.GetRequestBody<CancelRequestRequest>().TargetRequestId);
    }

    private static async Task ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int filled = 0;
        while (filled < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[filled..], cancellationToken);
            if (read == 0) throw new EndOfStreamException();
            filled += read;
        }
    }

    /// <summary>Bound on every harness barrier and condition wait: a lost
    /// race fails the test instead of hanging it.</summary>
    private static readonly TimeSpan BarrierTimeout = TimeSpan.FromSeconds(20);

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        using var deadline = new CancellationTokenSource(BarrierTimeout);
        while (!condition())
        {
            try
            {
                await Task.Delay(10, deadline.Token);
            }
            catch (OperationCanceledException)
            {
                throw new TimeoutException($"timed out waiting for {what}");
            }
        }
    }

    /// <summary>
    /// Wraps the client side of a pair: the request frame's write completion
    /// is held after its bytes pass through, so the provider deterministically
    /// replies before the writer resumes. The hold releases on the first read
    /// after a whole frame came back — which the client's reader loop issues
    /// only after it applied that reply.
    /// </summary>
    private sealed class HeldWriteStream : Stream
    {
        /// <summary>One armed hold: the per-arm gates, captured atomically by
        /// the I/O methods so an old frame can never signal a new hold's
        /// gates.</summary>
        private sealed class Hold
        {
            internal readonly TaskCompletionSource Gate = New();
            internal readonly TaskCompletionSource Dispatched = New();
            internal readonly TaskCompletionSource FrameGated = New();
            internal readonly TaskCompletionSource Flushed = New();
            internal Func<ReadOnlyMemory<byte>, bool>? GateFrame;
            internal bool HoldCompletionNext;
            internal bool HoldFlushReturn;

            internal static TaskCompletionSource New() => new(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        private readonly Stream _inner;
        private Hold _hold = new();

        // Stream-level frame tracking; the owning hold is captured when a
        // frame's first byte arrives, so a frame that starts under one arm
        // signals that arm's gate and never a later one.
        private readonly byte[] _header = new byte[ProtocolConstants.HeaderLength];
        private int _headerBytes;
        private int _payloadRemaining;
        private bool _frameComplete;
        private Hold _frameHold = new();

        internal HeldWriteStream(Stream inner) => _inner = inner;

        /// <summary>
        /// Signals when the reader loop took a whole reply frame in — after its
        /// dispatch to the request's completion. Separate from the writer's
        /// resume permission, and fresh per armed hold. The wait itself is
        /// bounded: a transport closing before the reader's next read must
        /// fail the test promptly instead of hanging on a signal that can no
        /// longer arrive.
        /// </summary>
        internal Task ReplyDispatched => _hold.Dispatched.Task.WaitAsync(BarrierTimeout);

        /// <summary>Signals when the gated frame's header reached the wire and
        /// its payload is held back. Bounded like <see cref="ReplyDispatched"/>.</summary>
        internal Task FrameGated => _hold.FrameGated.Task.WaitAsync(BarrierTimeout);

        /// <summary>Signals after a held write's bytes and flush both reached
        /// the transport successfully — await it before cancelling or
        /// disposing, so the producer's completion never races a cut flush.
        /// Bounded like <see cref="ReplyDispatched"/>.</summary>
        internal Task Flushed => _hold.Flushed.Task.WaitAsync(BarrierTimeout);

        /// <summary>Lets a held writer finish.</summary>
        internal void ResumeWriter() => _hold.Gate.TrySetResult();

        /// <summary>
        /// Fails the held write the way a broken transport would: the
        /// admitted frame's failure path runs while the frame is still
        /// incomplete, entirely under the test's control.
        /// </summary>
        internal void FailWriter() => _hold.Gate.TrySetException(new IOException("held write failed"));

        /// <summary>
        /// Holds the completion of the next payload write (its bytes pass
        /// through first) until <see cref="ResumeWriter"/>. Arming always
        /// creates a fresh hold: gates an earlier frame already released must
        /// never let the held write through.
        /// </summary>
        internal void HoldNextWriteCompletion()
        {
            _hold = new Hold { HoldCompletionNext = true };
        }

        /// <summary>
        /// Gates the identified frame's payload before it reaches the wire —
        /// after its header already went out — so the frame is genuinely
        /// truncated when the write deadline cuts the held write.
        /// </summary>
        internal void GateFrame(Func<ReadOnlyMemory<byte>, bool> identify)
        {
            _hold = new Hold { GateFrame = identify };
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
        {
            Hold hold = _hold;
            if (buffer.Length > ProtocolConstants.HeaderLength)
            {
                if (hold.GateFrame is { } gate && gate(buffer))
                {
                    hold.GateFrame = null;
                    hold.FrameGated.TrySetResult();
                    // The gate is the test's alone, with its own harness
                    // deadline: it holds the writer across the shutdown whose
                    // deadlines would otherwise unwind it — so drain ordering
                    // is observable — while a test that fails before releasing
                    // unwinds at the deadline instead of hanging the teardown.
                    await hold.Gate.Task.WaitAsync(BarrierTimeout).ConfigureAwait(false);
                }
                else if (hold.HoldCompletionNext)
                {
                    hold.HoldCompletionNext = false;
                    await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
                    // The bytes are out; only the flush's return is held (see
                    // FlushAsync) — the codec's actual flush runs and proves
                    // the ordering a test awaits before racing disposal.
                    hold.HoldFlushReturn = true;
                    return;
                }
            }
            await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// The actual flush: its success is the barrier a test awaits before
        /// cancelling or disposing, only its return is held, and a real
        /// failure propagates — never swallowed or replaced by an extra
        /// flush inside the write.
        /// </summary>
        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            await _inner.FlushAsync(cancellationToken).ConfigureAwait(false);
            _hold.Flushed.TrySetResult();
            if (_hold.HoldFlushReturn)
                await _hold.Gate.Task.WaitAsync(BarrierTimeout).ConfigureAwait(false);
        }

        public override void Flush() => _inner.Flush();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            if (_frameComplete)
            {
                _frameComplete = false;
                _frameHold.Dispatched.TrySetResult();
            }
            int read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            TrackRead(buffer.Span[..read]);
            return read;
        }

        private void TrackRead(ReadOnlySpan<byte> data)
        {
            while (data.Length > 0)
            {
                if (_headerBytes < _header.Length)
                {
                    if (_headerBytes == 0) _frameHold = _hold;
                    int take = Math.Min(_header.Length - _headerBytes, data.Length);
                    data[..take].CopyTo(_header.AsSpan(_headerBytes));
                    _headerBytes += take;
                    data = data[take..];
                    if (_headerBytes == _header.Length)
                        _payloadRemaining = (int)BinaryPrimitives.ReadUInt32LittleEndian(_header);
                    continue;
                }
                int used = Math.Min(_payloadRemaining, data.Length);
                _payloadRemaining -= used;
                data = data[used..];
                if (_payloadRemaining == 0)
                {
                    _frameComplete = true;
                    _headerBytes = 0;
                }
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }

    [Fact]
    public async Task Zero_Request_Timeout_Still_Bounds_The_Frame_Write()
    {
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.Zero, frameWriteTimeout: TimeSpan.FromMilliseconds(200));
        await pair.HelloAsync();

        // The peer stops reading: the frame fills the pipe buffer and the
        // write blocks. Even with the per-request timeout disabled, the
        // finite transport deadline cuts the admitted frame instead of
        // holding the send lock (and the caller's request) forever — and the
        // stalled frame is reported as the transport timeout it is, never as
        // the caller's own cancellation.
        var pending = pair.Client.SendAsync(Commands.ListActivity, new ListActivityRequest
        {
            ConnectionId = Guid.NewGuid(),
            Cursor = new string('c', 600 * 1024),
            Limit = 1,
        });
        ProtocolException failure = await Assert.ThrowsAsync<ProtocolException>(() => pending);
        Assert.Equal(ProtocolErrorCode.Timeout, failure.Error.Code);
    }

    [Fact]
    public async Task Competing_Reply_Never_Outraces_The_Registered_Cancellation()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(wrapTransport: transport => held = new HeldWriteStream(transport));
        await pair.HelloAsync();
        using var cancellation = new CancellationTokenSource();

        // The request frame's write completion is held: its bytes pass
        // through, so the provider reads the request and replies before the
        // writer is allowed to resume.
        held!.HoldNextWriteCompletion();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest(), cancellation.Token);
        var request = await pair.ReadAsync();
        cancellation.Cancel();
        await pair.SendAsync(Envelope.Response(request.RequestId, "get_status", new GetStatusResult
        {
            EventSequence = 1,
            Account = AccountStatus.SignedOut,
            Connections = Array.Empty<ConnectionStatus>(),
        }));

        // The competing reply is taken in while the writer is still held —
        // but the earlier cancellation settled the request's completion
        // first, so a late reply can never complete a cancelled request.
        await held.ReplyDispatched;
        held.ResumeWriter();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
    }

    [Fact]
    public void Frame_Write_Bound_Must_Be_Finite()
    {
        // The bound is what keeps a stopped reader from holding the send lock
        // forever — it cannot be disabled or made timer-unsupported.
        Assert.Throws<ArgumentOutOfRangeException>(() => new NamedPipeProtocolClient(new NamedPipeProtocolClientOptions
        {
            PipeName = "HFDrive.Protocol.Tests.unused",
            RequireServerAuthentication = false,
            RequestTimeout = TimeSpan.Zero,
            FrameWriteTimeout = Timeout.InfiniteTimeSpan,
        }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new NamedPipeProtocolClient(new NamedPipeProtocolClientOptions
        {
            PipeName = "HFDrive.Protocol.Tests.unused",
            RequireServerAuthentication = false,
            FrameWriteTimeout = TimeSpan.Zero,
        }));
    }

    [Fact]
    public async Task PreCancelled_Request_Sends_No_Frame_At_All()
    {
        await using var pair = await PipePair.CreateAsync();
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        // A pre-cancelled hello is never admitted — and, having never sent its
        // frame, it may not announce itself with a cancel_request that would
        // take the hello's place as the first frame on the wire.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => pair.Client.HelloAsync(cancellationToken: cancelled.Token));

        // The real hello is the first frame the provider sees.
        await pair.HelloAsync();
    }

    [Fact]
    public async Task Hello_Result_Survives_A_Dead_Transport_But_Readiness_Does_Not()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.Zero, wrapTransport: transport => held = new HeldWriteStream(transport),
            frameWriteTimeout: TimeSpan.FromSeconds(30));

        // The hello's reply lands and is dispatched while its write is still
        // finishing; the writer is then failed explicitly — the transport
        // closes — instead of racing a short frame timer against the read
        // that signals the dispatch.
        held!.HoldNextWriteCompletion();
        var hello = pair.Client.HelloAsync();
        var request = await pair.ReadAsync();
        await pair.SendAsync(Envelope.Response(request.RequestId, "hello", new HelloResult
        {
            ProtocolMajor = 1,
            ProtocolMinor = 0,
            ProviderVersion = "0.1.0",
            SupportedFeatures = Array.Empty<string>(),
            SupportedMinProtocolMinor = 0,
        }));
        await held.ReplyDispatched;
        held.FailWriter();

        // The acknowledged hello result is preserved …
        HelloResult result = await hello;
        Assert.Equal(1, result.ProtocolMajor);

        // … but readiness depends on a live transport: the next command must
        // report Closed instead of finding a "ready" client.
        await WaitUntilAsync(() => !pair.Client.IsReady, "the failed write to close the transport");
        Assert.False(pair.Client.IsReady);
        Assert.False(pair.Client.IsConnected);
        ProtocolException failure = await Assert.ThrowsAsync<ProtocolException>(
            () => pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest()));
        Assert.Equal(ProtocolErrorCode.Closed, failure.Error.Code);
    }

    [Fact]
    public async Task Failed_Cancel_Frame_Closes_Connection_Before_Another_Writer()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.Zero, wrapTransport: transport => held = new HeldWriteStream(transport),
            frameWriteTimeout: TimeSpan.FromSeconds(30));
        await pair.HelloAsync();
        // The hello's frame must be fully taken in before the hold is armed.
        await held!.ReplyDispatched;
        using var cancellation = new CancellationTokenSource();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest(), cancellation.Token);
        await pair.ReadAsync();

        // The cancel notification's payload is gated after its header reached
        // the wire: the payload never follows.
        held.GateFrame(payload => payload.Span.IndexOf("cancel_request"u8) >= 0);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);

        // The header is on the wire — the signal that the frame started — and
        // the competitor queues behind the still-held payload: real lock
        // contention before the write is explicitly failed.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var header = new byte[ProtocolConstants.HeaderLength];
        await ReadExactlyAsync(pair.Server, header, deadline.Token);
        await held.FrameGated;
        var competing = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        Assert.False(competing.IsCompleted);
        held.FailWriter();
        ProtocolException failure = await Assert.ThrowsAsync<ProtocolException>(() => competing);
        Assert.Equal(ProtocolErrorCode.Closed, failure.Error.Code);

        // EOF without the payload bytes: the truncated frame is all the wire
        // carries, and never the competing request.
        Assert.True(BinaryPrimitives.ReadUInt32LittleEndian(header) > 0);
        Assert.Equal(0, await pair.Server.ReadAsync(new byte[1], deadline.Token));
    }

    [Fact]
    public async Task Already_Dispatched_Reply_Is_Never_Discarded_By_A_Later_Cancel()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(wrapTransport: transport => held = new HeldWriteStream(transport));
        await pair.HelloAsync();
        // The hello's frame is fully taken in before the hold is armed.
        await held!.ReplyDispatched;
        using var cancellation = new CancellationTokenSource();

        held.HoldNextWriteCompletion();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest(), cancellation.Token);
        var request = await pair.ReadAsync();
        await pair.SendAsync(Envelope.Response(request.RequestId, "get_status", new GetStatusResult
        {
            EventSequence = 7,
            Account = AccountStatus.SignedOut,
            Connections = Array.Empty<ConnectionStatus>(),
        }));

        // The reply settles the request's completion first — its dispatch is
        // signaled separately from the writer's resume permission — and the
        // later hide lands while the writer is still finishing. It may not
        // discard the outcome that already won.
        await held.ReplyDispatched;
        cancellation.Cancel();
        held.ResumeWriter();

        GetStatusResult result = await pending;
        Assert.Equal(7ul, result.EventSequence);
    }

    [Fact]
    public async Task HeldWriteStream_Holds_Only_The_Armed_Flush_Return()
    {
        var inner = new ScriptedStream();
        var held = new HeldWriteStream(inner);
        held.HoldNextWriteCompletion();

        // The armed write passes its bytes through; the actual flush runs and
        // signals its success — only its return hangs until resumed.
        await held.WriteAsync(new byte[16], CancellationToken.None);
        Task flush = held.FlushAsync(CancellationToken.None);
        await held.Flushed;
        Assert.False(flush.IsCompleted);

        // The reply frame signals its dispatch but does not release the
        // flush — resume is a separate permission.
        inner.PushRead(new byte[] { 3, 0, 0, 0, 7, 8, 9 });
        var buffer = new byte[16];
        Assert.Equal(7, await held.ReadAsync(buffer, CancellationToken.None));
        using var stop = new CancellationTokenSource();
        var parked = held.ReadAsync(buffer, stop.Token).AsTask();
        await held.ReplyDispatched;
        Assert.False(flush.IsCompleted);

        // … and only the explicit resume lets the flush return.
        held.ResumeWriter();
        await flush;
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => parked);

        // Arming again uses a fresh gate: a resumed gate must never let the
        // next held flush through, or a test could pass against the very bug
        // it pins.
        held.HoldNextWriteCompletion();
        await held.WriteAsync(new byte[16], CancellationToken.None);
        Task second = held.FlushAsync(CancellationToken.None);
        await Task.Yield();
        Assert.False(second.IsCompleted);

        // Release and await the rearmed flush: the independent hold deadline
        // must never fault an unobserved task on a successful run.
        held.ResumeWriter();
        await second;
    }

    private sealed class ScriptedStream : Stream
    {
        private readonly System.Threading.Channels.Channel<byte[]> _reads =
            System.Threading.Channels.Channel.CreateUnbounded<byte[]>();

        internal void PushRead(byte[] chunk) => _reads.Writer.TryWrite(chunk);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            byte[] chunk = await _reads.Reader.ReadAsync(cancellationToken);
            chunk.AsSpan().CopyTo(buffer.Span);
            return chunk.Length;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
    }

    [Fact]
    public async Task Landed_Reply_Wins_Over_A_Concurrent_Write_Failure()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.Zero, wrapTransport: transport => held = new HeldWriteStream(transport),
            frameWriteTimeout: TimeSpan.FromSeconds(30));
        await pair.HelloAsync();
        // The hello's frame is fully taken in before the hold is armed.
        await held!.ReplyDispatched;

        held.HoldNextWriteCompletion();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        var request = await pair.ReadAsync();
        await pair.SendAsync(Envelope.Response(request.RequestId, "get_status", new GetStatusResult
        {
            EventSequence = 9,
            Account = AccountStatus.SignedOut,
            Connections = Array.Empty<ConnectionStatus>(),
        }));

        // The reply settles the request first — its dispatch is signalled
        // before the held writer is failed explicitly, never against a short
        // timer — and the failed write then damages the transport: the
        // mutation is reported as the success it is, never as a failure.
        await held.ReplyDispatched;
        held.FailWriter();
        GetStatusResult result = await pending;
        Assert.Equal(9ul, result.EventSequence);
    }

    [Fact]
    public async Task Deadline_That_Occurred_First_Is_Reported_As_Timeout_Not_Cancellation()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.FromMilliseconds(200), wrapTransport: transport => held = new HeldWriteStream(transport),
            frameWriteTimeout: TimeSpan.FromSeconds(5));
        await pair.HelloAsync();
        // The hello's frame is fully taken in before the hold is armed.
        await held!.ReplyDispatched;
        using var cancellation = new CancellationTokenSource();

        held.HoldNextWriteCompletion();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest(), cancellation.Token);
        await pair.ReadAsync();

        // The request deadline expires first and settles the timeout while the
        // write is still held (the frame bound is the transport's own, far
        // later) …
        await Task.Delay(500);

        // … a caller cancel arriving afterwards may not reclassify the
        // outcome that already occurred, and the request is still pending
        // behind the held write until it is explicitly released.
        cancellation.Cancel();
        Assert.False(pending.IsCompleted);
        held.ResumeWriter();

        ProtocolException failure = await Assert.ThrowsAsync<ProtocolException>(() => pending);
        Assert.Equal(ProtocolErrorCode.Timeout, failure.Error.Code);
    }

    [Fact]
    public async Task Expired_Request_Before_Admission_Leaves_The_Connection_Intact()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.FromMilliseconds(250),
            wrapTransport: transport => held = new HeldWriteStream(transport),
            frameWriteTimeout: TimeSpan.FromSeconds(30));
        await pair.HelloAsync();
        // The hello's frame is fully taken in before the hold is armed.
        await held!.ReplyDispatched;

        // The first writer is already acknowledged — its frame is out and the
        // provider replied — while its held write keeps the send lock.
        held.HoldNextWriteCompletion();
        var first = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        var firstRequest = await pair.ReadAsync();
        await pair.SendAsync(Envelope.Response(firstRequest.RequestId, "get_status", new GetStatusResult
        {
            EventSequence = 3,
            Account = AccountStatus.SignedOut,
            Connections = Array.Empty<ConnectionStatus>(),
        }));

        // The queued request expires on its own request deadline while the
        // acknowledged first writer still holds the lock — no caller
        // cancellation anywhere — and must report Timeout …
        var second = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        ProtocolException expired = await Assert.ThrowsAsync<ProtocolException>(() => second);
        Assert.Equal(ProtocolErrorCode.Timeout, expired.Error.Code);

        // … without queueing a frame: the wire stays silent until the next
        // real request, and the connection remains usable.
        using var probe = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => pair.Server.ReadAsync(new byte[1], probe.Token).AsTask());

        // The held writer finishes and its acknowledged mutation is returned
        // over the very same, intact connection.
        held.ResumeWriter();
        Assert.Equal(3ul, (await first).EventSequence);
        var third = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        var thirdRequest = await pair.ReadAsync();
        await pair.SendAsync(Envelope.Response(thirdRequest.RequestId, "get_status", new GetStatusResult
        {
            EventSequence = 4,
            Account = AccountStatus.SignedOut,
            Connections = Array.Empty<ConnectionStatus>(),
        }));
        Assert.Equal(4ul, (await third).EventSequence);
    }

    [Fact]
    public async Task Dispose_Drains_Admitted_Writers_And_Cancel_Notifications()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.Zero, wrapTransport: transport => held = new HeldWriteStream(transport),
            frameWriteTimeout: TimeSpan.FromSeconds(30));
        await pair.HelloAsync();
        await held!.ReplyDispatched;

        // One admitted writer holds the send lock with its frame already on
        // the wire; a cancel notification queues behind it.
        held.HoldNextWriteCompletion();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest());
        var request = await pair.ReadAsync();
        var notification = pair.Client.CancelAsync(request.RequestId);

        // The writer's bytes and its actual flush both succeeded — the
        // barrier says so — before anything disposes: the drain race can
        // never close the pipe under a flush the codec has not yet run.
        await held.Flushed;

        // Disposal runs while both are still in flight. Each one is drained
        // before the shared send lock and lifetime source are released: it
        // settles its own outcome — Closed, from the shutdown — never an
        // ObjectDisposedException from resources disposed underneath it.
        Task disposal = pair.Client.DisposeAsync().AsTask();
        await Task.Delay(250);
        Assert.False(disposal.IsCompleted);
        held.ResumeWriter();
        ProtocolException writer = await Assert.ThrowsAsync<ProtocolException>(() => pending);
        Assert.Equal(ProtocolErrorCode.Closed, writer.Error.Code);
        ProtocolException cancel = await Assert.ThrowsAsync<ProtocolException>(() => notification);
        Assert.Equal(ProtocolErrorCode.Closed, cancel.Error.Code);
        await disposal;

        // A send arriving with or after the disposal is rejected with the
        // connection's own Closed outcome — the shared resources are gone and
        // nothing may reach into them again.
        ProtocolException late = await Assert.ThrowsAsync<ProtocolException>(
            () => pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest()));
        Assert.Equal(ProtocolErrorCode.Closed, late.Error.Code);
    }

    [Fact]
    public async Task Dispose_Drains_The_FireAndForget_Cancel_Notification_Writer()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.Zero, wrapTransport: transport => held = new HeldWriteStream(transport),
            frameWriteTimeout: TimeSpan.FromSeconds(30));
        await pair.HelloAsync();
        await held!.ReplyDispatched;

        // A sent request is cancelled by its caller, so the writer fires the
        // best-effort cancel notification — the fire-and-forget writer, not a
        // public send — and its cancel_request frame is held mid-write.
        held.GateFrame(payload => payload.Span.IndexOf("cancel_request"u8) >= 0);
        using var cancellation = new CancellationTokenSource();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest(), cancellation.Token);
        await pair.ReadAsync();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);

        // The header is on the wire — the signal that the frame started — and
        // its payload is the held write: the notification writer is in flight.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var header = new byte[ProtocolConstants.HeaderLength];
        await ReadExactlyAsync(pair.Server, header, deadline.Token);
        await held.FrameGated;

        // Disposal runs while that notification writer is still in flight: it
        // is a drain unit like any other and holds the disposal …
        Task disposal = pair.Client.DisposeAsync().AsTask();
        await Task.Delay(250);
        Assert.False(disposal.IsCompleted);

        // … which completes only once the writer unwinds.
        held.FailWriter();
        await disposal;
    }

    [Fact]
    public async Task ACancelNotificationLateToADisposedClientIsDroppedNotFaulted()
    {
        HeldWriteStream? held = null;
        await using var pair = await PipePair.CreateAsync(
            requestTimeout: TimeSpan.Zero, wrapTransport: transport => held = new HeldWriteStream(transport),
            frameWriteTimeout: TimeSpan.FromSeconds(30));
        await pair.HelloAsync();
        await held!.ReplyDispatched;

        // The caller's cancellation settles the request while its frame write
        // is held; disposal then closes admission before the writer reaches
        // its cancel notification. The client's write and flush are known to
        // have succeeded first — the signal says so, and its return is the
        // held one — so the frame is fully out before anything cancels.
        held.HoldNextWriteCompletion();
        using var cancellation = new CancellationTokenSource();
        var pending = pair.Client.SendAsync(Commands.GetStatus, new GetStatusRequest(), cancellation.Token);
        await pair.ReadAsync();
        await held.Flushed;
        cancellation.Cancel();
        Task disposal = pair.Client.DisposeAsync().AsTask();
        held.ResumeWriter();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        await disposal;

        // The notification refused after disposal is dropped — never written
        // and never faulted on its discarded task: the wire carries nothing
        // behind the request frame (EOF or silence, never another frame).
        using var probe = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        int read;
        try
        {
            read = await pair.Server.ReadAsync(new byte[1], probe.Token);
        }
        catch (OperationCanceledException)
        {
            read = 0;
        }
        Assert.Equal(0, read);

        // The producer actually attempted a notification and it completed
        // successfully — a dropped notification is silent, never a fault on
        // the discarded task. A run that never fired one leaves the task
        // unset and proves nothing (the wire assertion alone cannot tell the
        // two apart).
        Assert.NotNull(pair.Client.LastCancelNotification);
        await pair.Client.LastCancelNotification;
        Assert.True(pair.Client.LastCancelNotification!.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task Request_Timeout_Reports_Timeout_Code()
    {
        await using var pair = await PipePair.CreateAsync(TimeSpan.FromMilliseconds(250));
        var pending = pair.Client.HelloAsync();
        await pair.ReadAsync();
        var failure = await Assert.ThrowsAsync<ProtocolException>(() => pending);
        Assert.Equal(ProtocolErrorCode.Timeout, failure.Error.Code);
    }
}
