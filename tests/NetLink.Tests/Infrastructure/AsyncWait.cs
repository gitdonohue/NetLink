namespace NetLink.Tests.Infrastructure;

public static class AsyncWait
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

    public static async Task<T> WithTimeout<T>(this Task<T> task, TimeSpan timeout, string description)
    {
        try
        {
            return await task.WaitAsync(timeout).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            throw new TimeoutException($"Timed out after {timeout.TotalSeconds:0.##}s waiting for {description}.");
        }
    }

    public static async Task WithTimeout(this Task task, TimeSpan timeout, string description)
    {
        try
        {
            await task.WaitAsync(timeout).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            throw new TimeoutException($"Timed out after {timeout.TotalSeconds:0.##}s waiting for {description}.");
        }
    }

    public static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string description, int pollMilliseconds = 10)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                throw new TimeoutException($"Timed out after {timeout.TotalSeconds:0.##}s waiting for {description}.");
            }
            await Task.Delay(pollMilliseconds).ConfigureAwait(false);
        }
    }
}
