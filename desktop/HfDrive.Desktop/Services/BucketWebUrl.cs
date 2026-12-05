using HfDrive.Protocol;

namespace HfDrive.Desktop.Services;

/// <summary>
/// Display-only Hub web page for a storage bucket. Every path component is
/// escaped, so literal Unicode, spaces, % and # names keep their exact meaning.
/// </summary>
public static class BucketWebUrl
{
    public static string For(string ownerNamespace, string bucketName) =>
        $"https://huggingface.co/buckets/{Uri.EscapeDataString(ownerNamespace)}/{Uri.EscapeDataString(bucketName)}";

    public static string For(Bucket bucket) => For(bucket.Namespace, bucket.Name);
}
