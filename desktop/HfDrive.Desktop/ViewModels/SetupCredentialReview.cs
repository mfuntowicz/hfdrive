namespace HfDrive.Desktop.ViewModels;

/// <summary>Consent invalidation rules shared by credential submission and Continue.</summary>
public static class SetupCredentialReview
{
    /// <summary>
    /// The first pair can be fenced into the already accepted preview. A pair
    /// replacing stored credentials invalidates that consent and requires a
    /// newly requested review before Connect can run.
    /// </summary>
    public static bool NeedsNewReview(bool credentialsWereStored, bool previewWasValid) =>
        credentialsWereStored && previewWasValid;

    /// <summary>
    /// A failed protection or staging attempt does not erase the fact that an
    /// earlier pair was stored. That history is what invalidates the old
    /// consent when a later replacement succeeds.
    /// </summary>
    public static bool CredentialsAfterStorageAttempt(bool credentialsWereStored, bool currentAttemptStored) =>
        credentialsWereStored || currentAttemptStored;

    /// <summary>Only a successful replacement requests and presents a new consent preview.</summary>
    public static bool ShouldRefreshReview(bool replacementReviewRequired, bool currentAttemptStored) =>
        replacementReviewRequired && currentAttemptStored;

    /// <summary>
    /// Runs the two operations of an existing-drive replacement in order.
    /// There is deliberately no setup-reservation step: verification starts
    /// only after the candidate was staged on that same drive.
    /// </summary>
    public static async Task<TResult?> StageAndVerifyReplacementAsync<TResult>(
        Func<Task<bool>> stage,
        Func<Task<TResult?>> verify)
        where TResult : class
    {
        if (!await stage().ConfigureAwait(true)) return null;
        return await verify().ConfigureAwait(true);
    }
}
