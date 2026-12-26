FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src
COPY src/CloudflareAccessUpdater.csproj .
RUN dotnet restore
COPY src/*.cs .
RUN dotnet publish -c Release --no-restore -o /app

FROM mcr.microsoft.com/dotnet/runtime:11.0
WORKDIR /app
COPY --from=build /app .
ENV STATE_DIRECTORY=/app/state
RUN mkdir /app/state && chown $APP_UID /app/state
USER $APP_UID
ENTRYPOINT ["dotnet", "CloudflareAccessUpdater.dll"]
