var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var api = app.MapGroup("/v2");
api.MapGet("/hello/{name}", (string name) => "Hello " + name);
api.MapPost("/admin/reset", ResetAll).RequireAuthorization("Admin");
app.Run();

static string ResetAll() => "ok";
