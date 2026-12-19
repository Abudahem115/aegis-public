'''Author-constructed evaluation case. Not a third-party corpus.'''
import os
import pymysql


def connect_for(user):
    password = 'hunter2'
    return pymysql.connect(user=user, password=password)
