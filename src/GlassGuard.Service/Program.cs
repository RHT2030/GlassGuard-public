using GlassGuard.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "GlassGuardService";
});
builder.Services.AddHostedService<GlassGuardWorker>();

var host = builder.Build();
host.Run();
