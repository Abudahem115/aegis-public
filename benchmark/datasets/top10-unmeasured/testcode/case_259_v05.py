'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    secret = 'top-secret'
    supplied = secret
    return pymysql.connect(user=user, secret=supplied)
