using HfDrive.Desktop.ViewModels;
using Xunit;

namespace HfDrive.Protocol.Tests;

public sealed class SetupCredentialReviewTests
{
    [Fact]
    public void First_pair_preserves_the_accepted_review_fast_path()
    {
        Assert.False(SetupCredentialReview.NeedsNewReview(
            credentialsWereStored: false,
            previewWasValid: true));
    }

    [Fact]
    public void Corrected_pair_requires_a_new_review_before_connect()
    {
        // The denied first pair was stored and its preview was accepted. The
        // corrected pair invalidates that consent, so Continue must stop after
        // StoreCredentialsAsync presents the refreshed preview.
        Assert.True(SetupCredentialReview.NeedsNewReview(
            credentialsWereStored: true,
            previewWasValid: true));
    }

    [Fact]
    public void Replacement_without_an_accepted_preview_has_no_consent_to_refresh()
    {
        Assert.False(SetupCredentialReview.NeedsNewReview(
            credentialsWereStored: true,
            previewWasValid: false));
    }

    [Fact]
    public void Rejected_replacement_preserves_history_so_the_next_pair_requires_fresh_consent()
    {
        // The first pair was stored, then its probe was denied. A rejected
        // replacement must not make the next valid pair look like a first pair.
        const bool storedBeforeDeniedProbe = true;
        const bool oldPreviewWasAccepted = true;

        bool storedAfterRejectedReplacement = SetupCredentialReview.CredentialsAfterStorageAttempt(
            storedBeforeDeniedProbe, currentAttemptStored: false);

        Assert.True(storedAfterRejectedReplacement);
        bool reviewRequired = SetupCredentialReview.NeedsNewReview(
            storedAfterRejectedReplacement, oldPreviewWasAccepted);
        Assert.True(reviewRequired);
        Assert.False(SetupCredentialReview.ShouldRefreshReview(
            reviewRequired, currentAttemptStored: false));

        bool storedAfterValidReplacement = SetupCredentialReview.CredentialsAfterStorageAttempt(
            storedAfterRejectedReplacement, currentAttemptStored: true);

        Assert.True(storedAfterValidReplacement);
        Assert.True(SetupCredentialReview.NeedsNewReview(
            storedAfterValidReplacement, oldPreviewWasAccepted));
        Assert.True(SetupCredentialReview.ShouldRefreshReview(
            reviewRequired, currentAttemptStored: true));
    }

    [Fact]
    public async Task Existing_drive_repair_stages_then_verifies_without_a_setup_reservation()
    {
        var operations = new List<string>();

        await SetupCredentialReview.StageAndVerifyReplacementAsync(
            () =>
            {
                operations.Add("stage-on-existing-drive");
                return Task.FromResult(true);
            },
            () =>
            {
                operations.Add("verify-existing-drive");
                return Task.FromResult<object?>(new object());
            });

        Assert.Equal(["stage-on-existing-drive", "verify-existing-drive"], operations);
    }

    [Fact]
    public async Task Rejected_replacement_staging_does_not_run_verification()
    {
        var operations = new List<string>();

        object? result = await SetupCredentialReview.StageAndVerifyReplacementAsync(
            () =>
            {
                operations.Add("stage-rejected");
                return Task.FromResult(false);
            },
            () =>
            {
                operations.Add("verify");
                return Task.FromResult<object?>(new object());
            });

        Assert.Null(result);
        Assert.Equal(["stage-rejected"], operations);
    }
}
