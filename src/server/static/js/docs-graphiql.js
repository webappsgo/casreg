(() => {
  const container = document.getElementById("graphiql");
  if (!container || !window.React || !window.ReactDOM || !window.GraphiQL) return;

  const fetcher = window.GraphiQL.createFetcher({url: container.dataset.endpoint});
  window.ReactDOM.render(
    window.React.createElement(window.GraphiQL, {
      fetcher,
      defaultQuery: "{ health { status version } }",
      headerEditorEnabled: false,
    }),
    container,
  );
})();
