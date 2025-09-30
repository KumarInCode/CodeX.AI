                                                                                    User (sends code snippet / uploads file)
                                                                                                  │
                                                                                                  ▼
                                                                                           FastAPI Endpoint
                                                                                                  │
                                                                                                  ▼
                                                                                    SemanticKernelCodeAnalyzer
                                                                                           │             │
                                                                                           ▼             ▼
                                                                                    StyleAgent      SecurityAgent
                                                                                    (Code Quality)   (Security Audit)
                                                                                           │             │
                                                                                           └──────► Results ◄───────┘
                                                                                                  │
                                                                                                  ▼
                                                                                    JSON Response (issues + summary)
                                                                                                  │
                                                                                                  ▼
                                                                                           (Optional) Excel Export
