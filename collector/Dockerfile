FROM golang:1.26.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /stoop-metrics ./cmd/stoop-metrics \
 && CGO_ENABLED=0 go build -trimpath -o /stoop-passes ./cmd/stoop-passes \
 && CGO_ENABLED=0 go build -trimpath -o /stoop-reports ./cmd/stoop-reports

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /stoop-metrics /stoop-metrics
COPY --from=build /stoop-passes /stoop-passes
COPY --from=build /stoop-reports /stoop-reports
USER nonroot:nonroot
ENTRYPOINT ["/stoop-metrics"]
